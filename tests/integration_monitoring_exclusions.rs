// SPDX-License-Identifier: AGPL-3.0-only
//! Integration tests for non-destructive monitoring exclusions (Maintainer Decision A1).
//!
//! Verifies that retired repositories (`__ar_console_registry__` & `MUOBSERVE_EXCLUDED_REPOS`),
//! retired service names (`MUOBSERVE_RETIRED_SERVICES`), pre-cutover telemetry floors
//! (`MUOBSERVE_MONITORING_SINCE_UNIX_NANO`), and persisted control state
//! (`__muobserve_monitoring_exclusions__` via `PUT /api/obs/v1/status/exclusions`) exclude
//! stale/retired items from causal problems, deterministic problems feed, and Smartscape while
//! retaining 100% of historical rows across `v_traces`, `v_logs`, `v_tests`, `v_benchmarks`, and
//! `v_jobs_history`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use mu_auth::{RoleLeases, HEADER_FORWARDED_USER, HEADER_PROXY_SECRET};
use mu_observable_hub::{
    build_console_api_router, build_console_api_router_with_auth, compute_causal_problems,
    compute_purepath_waterfall, compute_smartscape_topology, evaluate_canary_slo,
    evaluate_deterministic_problems, execute_guarded_sql, CausalProblemsFeedResponse,
    HotDuckDbStore, IngressEngine, McpServer, MonitoringExclusions, MonitoringExclusionsStatus,
    MuAuthFolioVerifier, ObsAuthVerifier, SmartscapeTopology,
};
use mu_observable_ipc::{
    BenchmarkRunEntry, CanarySloAssertionRequest, CentralJobRecord, CentralSubmoduleSnapshot,
    OtelLogEntry, OtelMetricEntry, OtelSpanEntry, QuerySubmoduleSnapshotsRequest, TestCaseRunEntry,
};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tower::ServiceExt;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

struct EnvRestoreGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvRestoreGuard {
    fn capture(keys: &[&'static str]) -> Self {
        let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        Self { saved }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn epoch_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

fn seed_bench_regression(store: &HotDuckDbStore, repo_key: &str, crate_name: &str, ts_ns: i64) {
    let mut runs = Vec::new();
    for i in 0..5 {
        runs.push(BenchmarkRunEntry {
            job_id: format!("job-base-{crate_name}-{i}"),
            repo_key: repo_key.into(),
            branch_key: "main".into(),
            commit_sha: format!("base-sha-{i}"),
            crate_name: crate_name.into(),
            bench_name: "hot_loop".into(),
            ns_per_iter: 1_000.0 + f64::from(i),
            std_dev_ns: 10.0,
            mad_ns: 5.0,
            p50_ns: 1_000.0,
            p95_ns: 1_010.0,
            p99_ns: 1_020.0,
            throughput_value: None,
            throughput_unit: None,
            arch: "riscv64gc".into(),
            cpu_cluster: "A100".into(),
            vlen_bits: 1024,
            timestamp_unix_nano: ts_ns - (10 - i64::from(i)) * 1_000_000_000,
            node_id: "worker-riscv64".into(),
        });
    }
    // Regressed candidate (+100%)
    runs.push(BenchmarkRunEntry {
        job_id: format!("job-cand-{crate_name}"),
        repo_key: repo_key.into(),
        branch_key: "feat/cand".into(),
        commit_sha: format!("cand-sha-{crate_name}"),
        crate_name: crate_name.into(),
        bench_name: "hot_loop".into(),
        ns_per_iter: 2_000.0,
        std_dev_ns: 15.0,
        mad_ns: 10.0,
        p50_ns: 2_000.0,
        p95_ns: 2_020.0,
        p99_ns: 2_030.0,
        throughput_value: None,
        throughput_unit: None,
        arch: "riscv64gc".into(),
        cpu_cluster: "A100".into(),
        vlen_bits: 1024,
        timestamp_unix_nano: ts_ns,
        node_id: "worker-riscv64".into(),
    });
    store.insert_benchmark_runs_batch(&runs).unwrap();
}

#[tokio::test]
async fn test_env_and_registry_exclusions_preserve_100pct_historical_rows() {
    let _guard = ENV_LOCK.lock().await;
    let _restore = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let cutover_ns = 1_700_001_000_000_000_000i64;
    let pre_cutover_ns = cutover_ns - 60_000_000_000;
    let post_cutover_ns = cutover_ns + 60_000_000_000;

    // Without env vars or DB tombstones, exclusions must be empty so existing fixtures stay intact
    assert!(MonitoringExclusions::resolve(&store).is_empty());

    // Seed pre-cutover remediated mu-ingress 508/self-proxy error span + log AND retired service spans
    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "trace-pre-ingress".into(),
                span_id: "span-pre-ingress".into(),
                parent_span_id: None,
                service_name: "mu-ingress".into(),
                node_id: "node-a".into(),
                span_name: "GET /api/obs/v1/causal-problems".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: pre_cutover_ns - 900_000_000,
                end_time_unix_nano: pre_cutover_ns,
                duration_ns: 900_000_000,
                status_code: "ERROR".into(),
                status_message: Some("508 Loop Detected".into()),
                attributes_json: "{}".into(),
            },
            // Post-cutover healthy mu-ingress span
            OtelSpanEntry {
                trace_id: "trace-post-ingress".into(),
                span_id: "span-post-ingress".into(),
                parent_span_id: None,
                service_name: "mu-ingress".into(),
                node_id: "node-a".into(),
                span_name: "GET /api/obs/v1/status/subsystems/".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: post_cutover_ns - 5_000_000,
                end_time_unix_nano: post_cutover_ns,
                duration_ns: 5_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
            // Retired service spans (both post-cutover and on an otherwise unused node)
            OtelSpanEntry {
                trace_id: "trace-retired-svc".into(),
                span_id: "span-retired-svc".into(),
                parent_span_id: None,
                service_name: "actionrunner-controller".into(),
                node_id: "retired-node".into(),
                span_name: "dispatch".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: post_cutover_ns - 800_000_000,
                end_time_unix_nano: post_cutover_ns,
                duration_ns: 800_000_000,
                status_code: "ERROR".into(),
                status_message: Some("legacy error".into()),
                attributes_json: "{}".into(),
            },
            // Active service with error post-cutover (MUST still surface!)
            OtelSpanEntry {
                trace_id: "trace-active-err".into(),
                span_id: "span-active-err".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "node-b".into(),
                span_name: "webhook.handle".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: post_cutover_ns - 700_000_000,
                end_time_unix_nano: post_cutover_ns,
                duration_ns: 700_000_000,
                status_code: "ERROR".into(),
                status_message: Some("active controller failure".into()),
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();

    store
        .insert_logs_batch(&[
            OtelLogEntry {
                timestamp_unix_nano: pre_cutover_ns,
                trace_id: "trace-pre-ingress".into(),
                span_id: "span-pre-ingress".into(),
                severity_number: 21,
                severity_text: "FATAL".into(),
                service_name: "mu-ingress".into(),
                node_id: "node-a".into(),
                body: "pre-cutover self-proxy panic".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
            OtelLogEntry {
                timestamp_unix_nano: post_cutover_ns,
                trace_id: "trace-retired-svc".into(),
                span_id: "span-retired-svc".into(),
                severity_number: 21,
                severity_text: "FATAL".into(),
                service_name: "actionrunner-rs".into(),
                node_id: "retired-node".into(),
                body: "legacy worker panic".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
        ])
        .unwrap();

    // Benchmarks & tests for:
    // 1) retired via __ar_console_registry__ ("lma1980/k3-core")
    // 2) excluded via MUOBSERVE_EXCLUDED_REPOS ("old-crate")
    // 3) active ("lma1980/mu-ci-controller") with pre-cutover test failure + post-cutover pass, plus regressed bench
    seed_bench_regression(&store, "lma1980/k3-core", "k3-core", post_cutover_ns);
    seed_bench_regression(&store, "lma1980/old-crate", "old-crate", post_cutover_ns);
    seed_bench_regression(
        &store,
        "lma1980/mu-ci-controller",
        "mu-ci-controller",
        post_cutover_ns,
    );

    store
        .insert_test_runs_batch(&[
            TestCaseRunEntry {
                job_id: "job-ret-test".into(),
                repo_key: "lma1980/k3-core".into(),
                branch_key: "main".into(),
                commit_sha: "sha-ret".into(),
                crate_name: "k3-core".into(),
                test_binary: "k3_core".into(),
                test_name: "test_retired_fail".into(),
                status: "failed".into(),
                duration_ms: 5.0,
                failure_summary: Some("retired repo failure".into()),
                timestamp_unix_nano: post_cutover_ns,
                node_id: "worker-riscv64".into(),
                arch: "riscv64gc".into(),
            },
            // Active repo had a pre-cutover failure followed by a post-cutover pass
            TestCaseRunEntry {
                job_id: "job-pre-fail".into(),
                repo_key: "lma1980/mu-ci-controller".into(),
                branch_key: "main".into(),
                commit_sha: "sha-pre".into(),
                crate_name: "mu-ci-controller".into(),
                test_binary: "mu_ci_controller".into(),
                test_name: "test_pre_cutover_flake".into(),
                status: "failed".into(),
                duration_ms: 3.0,
                failure_summary: Some("pre-cutover flake".into()),
                timestamp_unix_nano: pre_cutover_ns,
                node_id: "node-a".into(),
                arch: "x86_64".into(),
            },
            TestCaseRunEntry {
                job_id: "job-post-ok".into(),
                repo_key: "lma1980/mu-ci-controller".into(),
                branch_key: "main".into(),
                commit_sha: "sha-post".into(),
                crate_name: "mu-ci-controller".into(),
                test_binary: "mu_ci_controller".into(),
                test_name: "test_pre_cutover_flake".into(),
                status: "ok".into(),
                duration_ms: 2.0,
                failure_summary: None,
                timestamp_unix_nano: post_cutover_ns,
                node_id: "node-a".into(),
                arch: "x86_64".into(),
            },
        ])
        .unwrap();

    // Seed historical CI jobs for retired & active repos
    store
        .upsert_ci_state_batch(
            &[
                CentralJobRecord {
                    job_id: "job-hist-retired".into(),
                    event_type: "push".into(),
                    repo_name: "LMA1980/k3-core".into(),
                    repo_key: "lma1980/k3-core".into(),
                    clone_url: "https://github.com/LMA1980/k3-core.git".into(),
                    commit_sha: "sha-ret".into(),
                    ref_name: "refs/heads/main".into(),
                    branch_key: "main".into(),
                    sender: "LMA1980".into(),
                    queued_at_us: 1_700_000_000_000_000,
                    updated_at_us: 1_700_000_010_000_000,
                    status_state: "Completed".into(),
                    exit_code: Some(0),
                    duration_secs: Some(10),
                    quality_score: Some(95),
                    letter_grade: Some("A".into()),
                    coverage_pct: Some(90.0),
                    benchmark_summary: None,
                    tests_passed: Some(10),
                    tests_total: Some(10),
                    advisories_count: Some(0),
                    clippy_warnings: Some(0),
                    record_json: "{}".into(),
                },
                CentralJobRecord {
                    job_id: "job-hist-active".into(),
                    event_type: "push".into(),
                    repo_name: "LMA1980/mu-ci-controller".into(),
                    repo_key: "lma1980/mu-ci-controller".into(),
                    clone_url: "https://github.com/LMA1980/mu-ci-controller.git".into(),
                    commit_sha: "sha-post".into(),
                    ref_name: "refs/heads/main".into(),
                    branch_key: "main".into(),
                    sender: "LMA1980".into(),
                    queued_at_us: 1_700_001_050_000_000,
                    updated_at_us: 1_700_001_060_000_000,
                    status_state: "Completed".into(),
                    exit_code: Some(0),
                    duration_secs: Some(10),
                    quality_score: Some(100),
                    letter_grade: Some("A+".into()),
                    coverage_pct: Some(95.0),
                    benchmark_summary: None,
                    tests_passed: Some(20),
                    tests_total: Some(20),
                    advisories_count: Some(0),
                    clippy_warnings: Some(0),
                    record_json: "{}".into(),
                },
            ],
            &[],
            &[CentralSubmoduleSnapshot {
                parent_repo_key: "__ar_console_registry__".into(),
                branch_key: "console".into(),
                submodule_key: "registry".into(),
                submodule_path_key: "console".into(),
                latest_active_job_id: Some("registry".into()),
                latest_active_json: Some(
                    r#"{"fabric_rev":9,"retired_repos":{"LMA1980/k3-core":"2026-11-17T00:00:00Z"}}"#
                        .into(),
                ),
                latest_active_queued_us: Some(1_700_001_000_000_000),
                latest_completed_job_id: None,
                latest_completed_json: None,
                latest_completed_queued_us: None,
            }],
        )
        .unwrap();

    // Configure env exclusions
    std::env::set_var("MUOBSERVE_EXCLUDED_REPOS", "old-crate");
    std::env::set_var(
        "MUOBSERVE_RETIRED_SERVICES",
        "action-runner-controller,actionrunner-controller,action-runner-worker,actionrunner-rs,muconde-controller,muconde-agent,muregist,musentinel",
    );
    std::env::set_var(
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
        cutover_ns.to_string(),
    );

    // 1. Causal problems: only active mu-ci-controller appears; pre-cutover mu-ingress & retired services excluded
    let causal = compute_causal_problems(&store, 3600, Some(post_cutover_ns)).unwrap();
    let causal_entities: Vec<&str> = causal.iter().map(|p| p.impacted_entity.as_str()).collect();
    assert_eq!(causal_entities, vec!["mu-ci-controller"]);

    // 2. Smartscape topology: retired services and retired-only hosts disappear; mu-ingress is healthy (0 errors)
    let topo = compute_smartscape_topology(&store, 3600, Some(post_cutover_ns)).unwrap();
    let svc_names: Vec<&str> = topo.services.iter().map(|s| s.name.as_str()).collect();
    assert!(svc_names.contains(&"mu-ingress"));
    assert!(svc_names.contains(&"mu-ci-controller"));
    assert!(!svc_names.contains(&"actionrunner-controller"));
    assert!(!svc_names.contains(&"actionrunner-rs"));
    let host_names: Vec<&str> = topo.hosts.iter().map(|h| h.name.as_str()).collect();
    assert!(!host_names.contains(&"retired-node"));
    let ingress_svc = topo
        .services
        .iter()
        .find(|s| s.name == "mu-ingress")
        .unwrap();
    assert_eq!(ingress_svc.error_count, 0);
    assert_eq!(ingress_svc.health_state, "healthy");

    // 3. Deterministic problems feed: excludes retired repos, retired services, pre-cutover mu-ingress & pre-cutover test flake
    let det = evaluate_deterministic_problems(&store, 3600, Some(post_cutover_ns)).unwrap();
    let det_entities: Vec<&str> = det
        .problems
        .iter()
        .map(|p| p.impacted_entity.as_str())
        .collect();
    assert!(!det_entities.contains(&"mu-ingress"));
    assert!(!det_entities.contains(&"actionrunner-controller"));
    assert!(!det_entities.contains(&"actionrunner-rs"));
    assert!(!det_entities.contains(&"lma1980/k3-core"));
    assert!(!det_entities.contains(&"lma1980/old-crate"));
    assert!(det
        .problems
        .iter()
        .any(|p| p.impacted_entity == "mu-ci-controller" && p.category == "error_rate_breach"));
    assert!(det.problems.iter().any(|p| {
        p.impacted_entity == "lma1980/mu-ci-controller" && p.category == "benchmark_regression"
    }));
    assert!(!det.problems.iter().any(|p| p.category == "test_flakiness"));

    // 4. HTTP router endpoints (/api/obs/v1/problems & /api/obs/v1/smartscape) match active exclusions
    let router = build_console_api_router(store.clone());
    let prob_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prob_resp.status(), StatusCode::OK);
    let prob_feed: CausalProblemsFeedResponse =
        serde_json::from_slice(&prob_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(prob_feed
        .problems
        .iter()
        .all(|p| !p.impacted_entity.contains("k3-core")
            && !p.impacted_entity.contains("old-crate")
            && !p.impacted_entity.contains("actionrunner")
            && p.impacted_entity != "mu-ingress"));
    assert!(prob_feed
        .problems
        .iter()
        .any(|p| p.impacted_entity == "mu-ci-controller"));

    let sc_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/smartscape?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sc_resp.status(), StatusCode::OK);
    let sc_dto: SmartscapeTopology =
        serde_json::from_slice(&sc_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(sc_dto
        .services
        .iter()
        .all(|s| s.name != "actionrunner-controller" && s.name != "actionrunner-rs"));

    // 5. Maintainer Decision A1: 100% of historical rows MUST still exist in v_* views & guarded SQL / MCP
    assert_eq!(store.count_rows("v_traces").unwrap(), 4);
    assert_eq!(store.count_rows("v_logs").unwrap(), 2);
    assert_eq!(store.count_rows("v_tests").unwrap(), 3);
    assert_eq!(store.count_rows("v_benchmarks").unwrap(), 18);
    assert_eq!(store.count_rows("v_jobs_history").unwrap(), 2);

    let sql_res = execute_guarded_sql(
        &store,
        "SELECT COUNT(*) AS cnt FROM v_jobs_history WHERE repo_key = 'lma1980/k3-core'",
        10,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(sql_res.rows[0][0], json!(1));

    let mcp = McpServer::new(store.clone());
    let mcp_sql = mcp
        .call_tool(
            "execute_analytics_sql",
            &json!({
                "sql": "SELECT COUNT(*) AS cnt FROM v_traces WHERE service_name = 'mu-ingress' AND status_code = 'ERROR'"
            }),
        )
        .unwrap();
    assert_eq!(mcp_sql["rows"][0][0], json!(1));
}

#[tokio::test]
async fn test_put_status_exclusions_auth_persistence_and_dynamic_registry_sync() {
    let _guard = ENV_LOCK.lock().await;
    let _restore = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_700_002_000_000_000_000i64;
    let pre_ts = now_ts - 30_000_000_000;

    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "trace-dyn-pre".into(),
                span_id: "span-dyn-pre".into(),
                parent_span_id: None,
                service_name: "mu-ingress".into(),
                node_id: "node-a".into(),
                span_name: "GET /api/old".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: pre_ts - 500_000_000,
                end_time_unix_nano: pre_ts,
                duration_ns: 500_000_000,
                status_code: "ERROR".into(),
                status_message: Some("pre-cutover".into()),
                attributes_json: "{}".into(),
            },
            OtelSpanEntry {
                trace_id: "trace-dyn-legacy".into(),
                span_id: "span-dyn-legacy".into(),
                parent_span_id: None,
                service_name: "muregist".into(),
                node_id: "node-b".into(),
                span_name: "manifest.get".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 600_000_000,
                end_time_unix_nano: now_ts,
                duration_ns: 600_000_000,
                status_code: "ERROR".into(),
                status_message: Some("legacy registry error".into()),
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();
    seed_bench_regression(&store, "lma1980/muregist", "muregist", now_ts);

    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    let verifier = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-exclusions",
    )));
    verifier.bind_principal("viewer-user", 1, &["viewer"], RoleLeases::default());
    verifier.bind_principal(
        "admin-user",
        1,
        &["viewer", "platform-admin"],
        RoleLeases::default(),
    );
    verifier
        .activate_timed_role("admin-user", "platform-admin", true, epoch_ms_now())
        .expect("timed role");

    let auth: Arc<dyn ObsAuthVerifier> = verifier;
    let router = build_console_api_router_with_auth(store.clone(), ingress, auth);

    // 1. Anonymous GET and PUT fail closed (401) under public_status_only
    let anon_get = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/exclusions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_get.status(), StatusCode::UNAUTHORIZED);

    let viewer_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/exclusions")
                .header(HEADER_PROXY_SECRET, "edge-secret-exclusions")
                .header(HEADER_FORWARDED_USER, "viewer-user")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"retired_services": ["muregist"]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_put.status(), StatusCode::UNAUTHORIZED);

    // 2. Negative timestamp rejected with 400 Bad Request
    let bad_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/exclusions")
                .header(HEADER_PROXY_SECRET, "edge-secret-exclusions")
                .header(HEADER_FORWARDED_USER, "admin-user")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"monitoring_since_unix_nano": -5}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_put.status(), StatusCode::BAD_REQUEST);

    // 3. Authenticated platform-admin persists exclusions via PUT /api/obs/v1/status/exclusions
    let ok_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/exclusions")
                .header(HEADER_PROXY_SECRET, "edge-secret-exclusions")
                .header(HEADER_FORWARDED_USER, "admin-user")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "excluded_repos": ["LMA1980/MuRegist"],
                        "retired_services": ["MuRegist"],
                        "monitoring_since_unix_nano": now_ts - 10_000_000_000i64
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_put.status(), StatusCode::OK);
    let status_dto: MonitoringExclusionsStatus =
        serde_json::from_slice(&ok_put.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(status_dto.excluded_repos.contains("lma1980/muregist"));
    assert!(status_dto.retired_services.contains("muregist"));
    assert_eq!(
        status_dto.persisted.updated_by.as_deref(),
        Some("admin-user")
    );

    // 4. Viewer can read GET /api/obs/v1/status/exclusions and sees persisted + dynamic registry exclusions
    let viewer_get = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/exclusions")
                .header(HEADER_PROXY_SECRET, "edge-secret-exclusions")
                .header(HEADER_FORWARDED_USER, "viewer-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_get.status(), StatusCode::OK);
    let body_val: Value =
        serde_json::from_slice(&viewer_get.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(body_val["retired_services"], json!(["muregist"]));

    // 5. Problems feed & Smartscape reflect persisted exclusions immediately while v_* views retain all rows
    let prob_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .header(HEADER_PROXY_SECRET, "edge-secret-exclusions")
                .header(HEADER_FORWARDED_USER, "viewer-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prob_resp.status(), StatusCode::OK);
    let feed: CausalProblemsFeedResponse =
        serde_json::from_slice(&prob_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(feed.problems.is_empty());

    assert_eq!(store.count_rows("v_traces").unwrap(), 2);
    assert_eq!(store.count_rows("v_benchmarks").unwrap(), 6);

    // 6. Unfiltered query_submodule_snapshots never exposes __muobserve_monitoring_exclusions__
    let unfiltered = store
        .query_submodule_snapshots(&QuerySubmoduleSnapshotsRequest {
            request_id: "check".into(),
            parent_repo_key: None,
            submodule_key: None,
            branch_key: None,
        })
        .unwrap();
    assert!(unfiltered.is_empty());
}

#[tokio::test]
async fn test_batch_ci_execution_spans_excluded_from_latency_slo_and_causal_alerts() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env_guard = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    // Scenario A: Healthy multi-second batch CI execution spans on mu-ci-controller trigger
    // zero latency SLO or causal alerts while remaining visible in topology counts and v_traces.
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_794_892_800_000_000_000i64;
    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "trace-ci-ok-1".into(),
                span_id: "span-pipeline-1".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "node-b".into(),
                span_name: "ci.pipeline.run:LMA1980/mu-console".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 132_000_000_000,
                end_time_unix_nano: now_ts,
                duration_ns: 132_000_000_000, // 132s
                status_code: "OK".into(),
                status_message: None,
                attributes_json: r#"{"domain":"ci"}"#.into(),
            },
            OtelSpanEntry {
                trace_id: "trace-ci-ok-1".into(),
                span_id: "span-stage-fmt".into(),
                parent_span_id: Some("span-pipeline-1".into()),
                service_name: "mu-ci-controller".into(),
                node_id: "node-b".into(),
                span_name: "ci.stage.dispatch:fmt-check".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: now_ts - 130_000_000_000,
                end_time_unix_nano: now_ts - 106_000_000_000,
                duration_ns: 24_000_000_000, // 24s
                status_code: "OK".into(),
                status_message: None,
                attributes_json: r#"{"domain":"ci"}"#.into(),
            },
        ])
        .unwrap();

    let causal_ok = compute_causal_problems(&store, 3600, Some(now_ts)).unwrap();
    assert!(
        causal_ok.is_empty(),
        "OK batch CI spans must not produce causal problems: {causal_ok:?}"
    );

    let det_ok = evaluate_deterministic_problems(&store, 3600, Some(now_ts)).unwrap();
    assert_eq!(det_ok.open_count, 0, "unexpected problems: {det_ok:?}");

    let topo_ok = compute_smartscape_topology(&store, 3600, Some(now_ts)).unwrap();
    let ctrl_node = topo_ok
        .services
        .iter()
        .find(|s| s.name == "mu-ci-controller")
        .expect("mu-ci-controller present in Smartscape");
    assert_eq!(ctrl_node.span_count, 2);
    assert_eq!(ctrl_node.error_count, 0);
    assert_eq!(ctrl_node.p95_latency_ms, 0.0);
    assert_eq!(ctrl_node.health_state, "healthy");

    // 100% raw DuckDB view retention verified per Maintainer Decision A1
    assert_eq!(store.count_rows("v_traces").unwrap(), 2);
    let sql_res = execute_guarded_sql(
        &store,
        "SELECT span_name FROM v_traces ORDER BY span_name",
        10,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(sql_res.rows.len(), 2);
    assert_eq!(
        sql_res.rows[0][0],
        Value::String("ci.pipeline.run:LMA1980/mu-console".into())
    );
    assert_eq!(
        sql_res.rows[1][0],
        Value::String("ci.stage.dispatch:fmt-check".into())
    );

    // Scenario B: Interactive 10ms RPC alongside an ERROR batch CI span keeps latency healthy
    // while surfacing PROB-ERRORS-* and causal error attribution pointing to the ERROR trace.
    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "trace-rpc-healthy".into(),
                span_id: "span-rpc-healthy".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "node-b".into(),
                span_name: "GET /api/repos".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 10_000_000,
                end_time_unix_nano: now_ts,
                duration_ns: 10_000_000, // 10ms
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
            OtelSpanEntry {
                trace_id: "trace-ci-err-1".into(),
                span_id: "span-stage-err".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "node-b".into(),
                span_name: "ci.stage.dispatch:test-check".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: now_ts - 24_000_000_000,
                end_time_unix_nano: now_ts,
                duration_ns: 24_000_000_000,
                status_code: "ERROR".into(),
                status_message: Some("stage failed".into()),
                attributes_json: r#"{"domain":"ci"}"#.into(),
            },
        ])
        .unwrap();

    let causal_err = compute_causal_problems(&store, 3600, Some(now_ts)).unwrap();
    assert_eq!(causal_err.len(), 1);
    assert_eq!(causal_err[0].category, "error_rate_spike");
    assert_eq!(
        causal_err[0].root_cause_trace_id.as_deref(),
        Some("trace-ci-err-1")
    );

    let det_err = evaluate_deterministic_problems(&store, 3600, Some(now_ts)).unwrap();
    assert!(!det_err
        .problems
        .iter()
        .any(|p| p.problem_id == "PROB-LATENCY-mu-ci-controller"));
    let err_card = det_err
        .problems
        .iter()
        .find(|p| p.problem_id == "PROB-ERRORS-mu-ci-controller")
        .expect("PROB-ERRORS-mu-ci-controller raised on ERROR CI span");
    assert_eq!(
        err_card.root_cause_trace_id.as_deref(),
        Some("trace-ci-err-1")
    );

    // Scenario C: Slow interactive RPC trace is attributed (not the 132s OK batch CI trace).
    let store2 = HotDuckDbStore::open_in_memory().expect("open store2");
    let mut mixed_spans = Vec::new();
    mixed_spans.push(OtelSpanEntry {
        trace_id: "trace-batch-slow".into(),
        span_id: "span-batch-slow".into(),
        parent_span_id: None,
        service_name: "mu-ci-controller".into(),
        node_id: "node-b".into(),
        span_name: "ci.pipeline.run:LMA1980/mu-console".into(),
        span_kind: "SERVER".into(),
        start_time_unix_nano: now_ts - 132_000_000_000,
        end_time_unix_nano: now_ts,
        duration_ns: 132_000_000_000,
        status_code: "OK".into(),
        status_message: None,
        attributes_json: r#"{"domain":"ci"}"#.into(),
    });
    for i in 0..18 {
        mixed_spans.push(OtelSpanEntry {
            trace_id: format!("trace-rpc-fast-{i}"),
            span_id: format!("span-rpc-fast-{i}"),
            parent_span_id: None,
            service_name: "mu-ci-controller".into(),
            node_id: "node-b".into(),
            span_name: "GET /api/jobs".into(),
            span_kind: "SERVER".into(),
            start_time_unix_nano: now_ts - 20_000_000 + i * 1_000_000,
            end_time_unix_nano: now_ts - 15_000_000 + i * 1_000_000,
            duration_ns: 5_000_000,
            status_code: "OK".into(),
            status_message: None,
            attributes_json: "{}".into(),
        });
    }
    mixed_spans.push(OtelSpanEntry {
        trace_id: "trace-rpc-slow-1".into(),
        span_id: "span-rpc-slow-1".into(),
        parent_span_id: None,
        service_name: "mu-ci-controller".into(),
        node_id: "node-b".into(),
        span_name: "GET /api/jobs".into(),
        span_kind: "SERVER".into(),
        start_time_unix_nano: now_ts - 500_000_000,
        end_time_unix_nano: now_ts,
        duration_ns: 500_000_000, // 500ms > 250ms and MAD spike over 5ms baseline
        status_code: "OK".into(),
        status_message: None,
        attributes_json: "{}".into(),
    });
    mixed_spans.push(OtelSpanEntry {
        trace_id: "trace-rpc-slow".into(),
        span_id: "span-rpc-slow".into(),
        parent_span_id: None,
        service_name: "mu-ci-controller".into(),
        node_id: "node-b".into(),
        span_name: "GET /api/jobs".into(),
        span_kind: "SERVER".into(),
        start_time_unix_nano: now_ts - 600_000_000,
        end_time_unix_nano: now_ts,
        duration_ns: 600_000_000, // 600ms slowest interactive RPC trace
        status_code: "OK".into(),
        status_message: None,
        attributes_json: "{}".into(),
    });
    store2.insert_spans_batch(&mixed_spans).unwrap();

    let det_slow = evaluate_deterministic_problems(&store2, 3600, Some(now_ts)).unwrap();
    let lat_card = det_slow
        .problems
        .iter()
        .find(|p| p.problem_id == "PROB-LATENCY-mu-ci-controller")
        .expect("PROB-LATENCY raised by slow interactive RPC");
    assert_eq!(
        lat_card.root_cause_trace_id.as_deref(),
        Some("trace-rpc-slow")
    );

    let causal_slow = compute_causal_problems(&store2, 3600, Some(now_ts)).unwrap();
    assert_eq!(causal_slow.len(), 1);
    assert_eq!(causal_slow[0].category, "latency_regression");
    assert_eq!(
        causal_slow[0].root_cause_trace_id.as_deref(),
        Some("trace-rpc-slow")
    );
}

#[tokio::test]
async fn test_canary_excludes_ci_job_console_logs_while_preserving_v_logs() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env_guard = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_794_900_100_000_000_000i64;

    store
        .insert_spans_batch(&[OtelSpanEntry {
            trace_id: "trace-ci-docs".into(),
            span_id: "span-ci-docs".into(),
            parent_span_id: None,
            service_name: "mu-ci-worker".into(),
            node_id: "worker-aarch64".into(),
            span_name: "ci.stage.dispatch:docs-check".into(),
            span_kind: "SERVER".into(),
            start_time_unix_nano: now_ts - 30_000_000_000,
            end_time_unix_nano: now_ts,
            duration_ns: 30_000_000_000,
            status_code: "OK".into(),
            status_message: None,
            attributes_json: r#"{"domain":"ci"}"#.into(),
        }])
        .unwrap();

    // Passing CI test stdout/stderr INFO lines and INFO informational text containing "panic".
    store
        .insert_logs_batch(&[
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 2_000_000_000,
                trace_id: "trace-ci-docs".into(),
                span_id: "span-ci-docs".into(),
                severity_number: 9,
                severity_text: "INFO".into(),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-aarch64".into(),
                body: "test test_challenge_4_abrupt_abort_and_panic_determinism ... ok".into(),
                attributes_json: r#"{"line_no":937,"stream":"stderr"}"#.into(),
                job_id: Some("job-ci-18".into()),
                stage_id: Some("docs-check".into()),
            },
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 1_500_000_000,
                trace_id: "trace-ci-docs".into(),
                span_id: "span-ci-docs".into(),
                severity_number: 9,
                severity_text: "INFO".into(),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-aarch64".into(),
                body: "test concurrency::tests::lock_released_on_panic_and_cancel ... ok".into(),
                attributes_json: r#"{"line_no":817,"stream":"stdout"}"#.into(),
                job_id: None,
                stage_id: None,
            },
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 1_000_000_000,
                trace_id: "trace-ci-docs".into(),
                span_id: "span-ci-docs".into(),
                severity_number: 9,
                severity_text: "INFO".into(),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-aarch64".into(),
                body: "running panic handler verification probe".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
        ])
        .unwrap();

    let det_clean = evaluate_deterministic_problems(&store, 3600, Some(now_ts)).unwrap();
    assert_eq!(
        det_clean.open_count, 0,
        "unexpected problems: {det_clean:?}"
    );

    let slo_clean = evaluate_canary_slo(
        &store,
        &CanarySloAssertionRequest {
            request_id: "ci-console-clean".into(),
            service_name: "mu-ci-worker".into(),
            candidate_digest: "sha256:clean".into(),
            node_id: "worker-aarch64".into(),
            bake_window_secs: 60,
            max_error_logs: 0,
            max_p99_latency_ms: 100.0,
        },
        Some(now_ts),
    )
    .unwrap();
    assert!(slo_clean.healthy);
    assert!(!slo_clean.taint_recommended);

    // Maintainer Decision A1: 100% of CI console log rows remain queryable in v_logs.
    assert_eq!(store.count_rows("v_logs").unwrap(), 3);
    let sql_logs = execute_guarded_sql(
        &store,
        "SELECT COUNT(*) FROM v_logs WHERE LOWER(body) LIKE '%panic%'",
        10,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(sql_logs.rows[0][0], json!(3));

    // Real daemon ERROR crash log and FATAL crash log (job_id = None, line_no = 0) MUST surface!
    store
        .insert_logs_batch(&[
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 500_000_000,
                trace_id: "trace-ctrl-panic".into(),
                span_id: "span-ctrl-panic".into(),
                severity_number: 17,
                severity_text: "ERROR".into(),
                service_name: "mu-ci-controller".into(),
                node_id: "node-a".into(),
                body: "daemon task panic in dispatcher".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 250_000_000,
                trace_id: "trace-mr-fatal".into(),
                span_id: "span-mr-fatal".into(),
                severity_number: 21,
                severity_text: "FATAL".into(),
                service_name: "model-runner".into(),
                node_id: "worker-riscv64".into(),
                body: "unrecoverable runtime fault".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
        ])
        .unwrap();

    let det_crash = evaluate_deterministic_problems(&store, 3600, Some(now_ts)).unwrap();
    assert!(!det_crash
        .problems
        .iter()
        .any(|p| p.problem_id == "PROB-CANARY-mu-ci-worker"));
    assert!(det_crash
        .problems
        .iter()
        .any(|p| p.problem_id == "PROB-CANARY-mu-ci-controller" && p.category == "canary_taint"));
    assert!(det_crash
        .problems
        .iter()
        .any(|p| p.problem_id == "PROB-CANARY-model-runner" && p.category == "canary_taint"));

    let slo_crash = evaluate_canary_slo(
        &store,
        &CanarySloAssertionRequest {
            request_id: "ctrl-panic".into(),
            service_name: "mu-ci-controller".into(),
            candidate_digest: "sha256:bad".into(),
            node_id: "node-a".into(),
            bake_window_secs: 60,
            max_error_logs: 0,
            max_p99_latency_ms: 100.0,
        },
        Some(now_ts),
    )
    .unwrap();
    assert!(!slo_crash.healthy);
    assert!(slo_crash.taint_recommended);
    assert_eq!(store.count_rows("v_logs").unwrap(), 5);
}

#[tokio::test]
async fn test_heartbeat_uses_multi_signal_liveness_across_traces_metrics_and_logs() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env_guard = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_794_900_100_000_000_000i64;

    // All nodes ran their last trace span well over 300s ago:
    // - worker-aarch64: last trace 4500s ago, fresh metric 3s ago -> ALIVE
    // - node-a: last trace 1200s ago, fresh log 5s ago -> ALIVE
    // - node-stale: last trace 600s ago, last metric 550s ago, last log 500s ago -> STALE (500s)
    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "tr-aarch64-old".into(),
                span_id: "sp-aarch64-old".into(),
                parent_span_id: None,
                service_name: "mu-ci-worker".into(),
                node_id: "worker-aarch64".into(),
                span_name: "ci.stage.dispatch:fmt-check".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 4_510_000_000_000,
                end_time_unix_nano: now_ts - 4_500_000_000_000,
                duration_ns: 10_000_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
            OtelSpanEntry {
                trace_id: "tr-node-a-old".into(),
                span_id: "sp-node-a-old".into(),
                parent_span_id: None,
                service_name: "mu-ingress".into(),
                node_id: "node-a".into(),
                span_name: "GET /healthz".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 1_200_005_000_000,
                end_time_unix_nano: now_ts - 1_200_000_000_000,
                duration_ns: 5_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
            OtelSpanEntry {
                trace_id: "tr-stale-old".into(),
                span_id: "sp-stale-old".into(),
                parent_span_id: None,
                service_name: "mu-ci-worker".into(),
                node_id: "node-stale".into(),
                span_name: "ci.stage.dispatch:build-check".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 610_000_000_000,
                end_time_unix_nano: now_ts - 600_000_000_000,
                duration_ns: 10_000_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();

    store
        .insert_metrics_batch(&[
            OtelMetricEntry {
                timestamp_unix_nano: now_ts - 3_000_000_000, // 3s ago -> keeps worker-aarch64 healthy & sets anchor_ts
                service_name: "mu-observable-sentinel".into(),
                node_id: "worker-aarch64".into(),
                metric_name: "host.cpu.utilization".into(),
                metric_unit: "pct".into(),
                value_f64: 12.0,
                arch: "aarch64".into(),
                cpu_cluster: None,
                vlen_bits: None,
                memlock_used_bytes: None,
                memlock_limit_bytes: None,
                trace_id: None,
                span_id: None,
                attributes_json: "{}".into(),
            },
            OtelMetricEntry {
                timestamp_unix_nano: now_ts - 550_000_000_000, // stale 550s ago
                service_name: "mu-observable-sentinel".into(),
                node_id: "node-stale".into(),
                metric_name: "host.cpu.utilization".into(),
                metric_unit: "pct".into(),
                value_f64: 4.0,
                arch: "x86_64".into(),
                cpu_cluster: None,
                vlen_bits: None,
                memlock_used_bytes: None,
                memlock_limit_bytes: None,
                trace_id: None,
                span_id: None,
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();

    store
        .insert_logs_batch(&[
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 5_000_000_000, // 5s ago -> keeps node-a healthy
                trace_id: String::new(),
                span_id: String::new(),
                severity_number: 9,
                severity_text: "INFO".into(),
                service_name: "mu-ingress".into(),
                node_id: "node-a".into(),
                body: "keepalive OK".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 500_000_000_000, // stale 500s ago across all 3 views
                trace_id: String::new(),
                span_id: String::new(),
                severity_number: 9,
                severity_text: "INFO".into(),
                service_name: "mu-ci-worker".into(),
                node_id: "node-stale".into(),
                body: "last log before going silent".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            },
        ])
        .unwrap();

    // Check with explicit now_ts and implicit anchor_ts (None -> MAX across traces/metrics/logs)
    for now_arg in [Some(now_ts), None] {
        let det = evaluate_deterministic_problems(&store, 7200, now_arg).unwrap();
        assert!(!det
            .problems
            .iter()
            .any(|p| p.problem_id == "PROB-HEARTBEAT-worker-aarch64"));
        assert!(!det
            .problems
            .iter()
            .any(|p| p.problem_id == "PROB-HEARTBEAT-node-a"));
        let stale_card = det
            .problems
            .iter()
            .find(|p| p.problem_id == "PROB-HEARTBEAT-node-stale")
            .expect(
                "node-stale must trigger heartbeat staleness when silent >300s across all signals",
            );
        assert_eq!(stale_card.category, "heartbeat_staleness");
    }

    assert_eq!(store.count_rows("v_traces").unwrap(), 3);
    assert_eq!(store.count_rows("v_metrics").unwrap(), 2);
    assert_eq!(store.count_rows("v_logs").unwrap(), 2);
}

#[tokio::test]
async fn test_ci_regressions_and_user_ci_exit_spans_excluded_from_runtime_problems_feed() {
    let _guard = ENV_LOCK.lock().await;
    let _restore = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_795_000_000_000_000_000i64;

    // 1. Seed a failing/flaky test run and a benchmark regression (CI inner steps, NOT runtime SLOs)
    store
        .insert_test_runs_batch(&[
            TestCaseRunEntry {
                job_id: "job-ci-1".into(),
                repo_key: "lma1980/jero-core".into(),
                branch_key: "main".into(),
                commit_sha: "sha-ci-1".into(),
                crate_name: "jero-core".into(),
                test_binary: "cargo-test".into(),
                test_name: "test_ci_step_fail".into(),
                status: "failed".into(),
                duration_ms: 4.0,
                failure_summary: Some("assertion failed in cargo test".into()),
                timestamp_unix_nano: now_ts - 2_000_000_000,
                node_id: "node-a".into(),
                arch: "x86_64".into(),
            },
            TestCaseRunEntry {
                job_id: "job-ci-2".into(),
                repo_key: "lma1980/jero-core".into(),
                branch_key: "main".into(),
                commit_sha: "sha-ci-2".into(),
                crate_name: "jero-core".into(),
                test_binary: "cargo-test".into(),
                test_name: "test_ci_step_fail".into(),
                status: "ok".into(),
                duration_ms: 4.0,
                failure_summary: None,
                timestamp_unix_nano: now_ts - 1_000_000_000,
                node_id: "node-a".into(),
                arch: "x86_64".into(),
            },
        ])
        .unwrap();
    seed_bench_regression(&store, "lma1980/jero-core", "jero-core", now_ts);

    // 2. Seed non-infra CI exit spans (with ERROR status) AND logical node_id="controller" stale span
    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "trace-user-ci-stage".into(),
                span_id: "span-user-ci-stage".into(),
                parent_span_id: None,
                service_name: "mu-ci-worker".into(),
                node_id: "node-a".into(),
                span_name: "ci.stage.test-check".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: now_ts - 10_000_000_000,
                end_time_unix_nano: now_ts - 5_000_000_000,
                duration_ns: 5_000_000_000,
                status_code: "ERROR".into(),
                status_message: Some("cargo test exited with code 101".into()),
                attributes_json:
                    r#"{"job_id":"job-ci-1","stage_id":"test-check","exit_code":101,"infra_error":false,"outcome":"user_failure"}"#
                        .into(),
            },
            OtelSpanEntry {
                trace_id: "trace-user-ci-pipeline".into(),
                span_id: "span-user-ci-pipeline".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "controller".into(),
                span_name: "ci.pipeline.run:LMA1980/jero-core".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 600_000_000_000,
                end_time_unix_nano: now_ts - 590_000_000_000,
                duration_ns: 10_000_000_000,
                status_code: "ERROR".into(),
                status_message: Some("CI stage test-check failed".into()),
                attributes_json: r#"{"job_id":"job-ci-1","repo":"LMA1980/jero-core"}"#.into(),
            },
            OtelSpanEntry {
                trace_id: "trace-healthy-host".into(),
                span_id: "span-healthy-host".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "node-a".into(),
                span_name: "GET /api/jobs".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now_ts - 5_000_000,
                end_time_unix_nano: now_ts,
                duration_ns: 5_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();

    // Verify /api/obs/v1/problems has ZERO runtime problems (no PROB-TEST-*, PROB-BENCH-*,
    // PROB-CAUSAL-*, PROB-ERRORS-*, or PROB-HEARTBEAT-controller).
    let router = build_console_api_router(store.clone());
    let prob_resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prob_resp.status(), StatusCode::OK);
    let prob_feed: CausalProblemsFeedResponse =
        serde_json::from_slice(&prob_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        prob_feed.problems.is_empty(),
        "CI inner-step tests/benchmarks and user CI failures must not leak into runtime /api/obs/v1/problems: {:?}",
        prob_feed.problems
    );

    // Verify MCP analytics / regression gate still accurately sees the flaky test & benchmark regression.
    let mcp = McpServer::new(store.clone());
    let flk = mcp
        .call_tool(
            "get_test_flakiness",
            &json!({ "repo_key": "lma1980/jero-core" }),
        )
        .unwrap();
    let flk_tests = flk["tests"].as_array().expect("tests array");
    assert!(!flk_tests.is_empty());
    let bench = mcp
        .call_tool(
            "check_benchmark_regressions",
            &json!({ "repo_key": "lma1980/jero-core", "candidate_commit": "cand-sha-jero-core" }),
        )
        .unwrap();
    assert_eq!(bench["report"]["verdict"], "Fail");

    // Verify genuine infra_error=true batch CI span DOES still surface a runtime problem!
    store
        .insert_spans_batch(&[OtelSpanEntry {
            trace_id: "trace-infra-ci-err".into(),
            span_id: "span-infra-ci-err".into(),
            parent_span_id: None,
            service_name: "mu-ci-worker".into(),
            node_id: "node-a".into(),
            span_name: "ci.stage.test-check".into(),
            span_kind: "INTERNAL".into(),
            start_time_unix_nano: now_ts - 2_000_000_000,
            end_time_unix_nano: now_ts,
            duration_ns: 2_000_000_000,
            status_code: "ERROR".into(),
            status_message: Some("sandbox exec failure".into()),
            attributes_json:
                r#"{"job_id":"job-ci-9","stage_id":"test-check","exit_code":127,"infra_error":true,"outcome":"infra_failure"}"#
                    .into(),
        }])
        .unwrap();
    // Explicitly invalidate the 2s problem-cards TTL cache so the new span is visible immediately.
    store.invalidate_problem_cards_cache();
    let router2 = build_console_api_router(store.clone());
    let prob_resp2 = router2
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let prob_feed2: CausalProblemsFeedResponse =
        serde_json::from_slice(&prob_resp2.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(
        prob_feed2
            .problems
            .iter()
            .any(|p| p.impacted_entity == "mu-ci-worker"),
        "genuine infra_error=true worker span must still surface runtime problem: {:?}",
        prob_feed2.problems
    );

    // Verify canary SLO evaluation ignores user CI exit spans as well.
    let slo = evaluate_canary_slo(
        &store,
        &CanarySloAssertionRequest {
            request_id: "req-slo".into(),
            service_name: "mu-ci-controller".into(),
            candidate_digest: "sha256:ctrl".into(),
            node_id: String::new(),
            bake_window_secs: 3600,
            max_error_logs: 0,
            max_p99_latency_ms: 100.0,
        },
        Some(now_ts),
    )
    .unwrap();
    assert!(
        slo.healthy,
        "controller canary SLO breached by user CI span: {}",
        slo.reason
    );
}

#[tokio::test]
async fn test_failing_test_surfaces_in_problems_and_clears_immediately_when_fixed() {
    let _guard = ENV_LOCK.lock().await;
    let _restore = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_795_000_000_000_000_000i64;

    let mk_run = |offset_secs: i64, job_id: &str, sha: &str, test_name: &str, status: &str| {
        TestCaseRunEntry {
            job_id: job_id.into(),
            repo_key: "lma1980/jero-core".into(),
            branch_key: "main".into(),
            commit_sha: sha.into(),
            crate_name: "jero-core".into(),
            test_binary: "cargo-test".into(),
            test_name: test_name.into(),
            status: status.into(),
            duration_ms: 5.0,
            failure_summary: if status == "failed" {
                Some("assertion failed".into())
            } else {
                None
            },
            timestamp_unix_nano: now_ts + offset_secs * 1_000_000_000,
            node_id: "node-a".into(),
            arch: "x86_64".into(),
        }
    };

    // 1. Two tests fail on sha-1 -> GET /api/obs/v1/problems surfaces 2 PROB-TEST-* cards.
    store
        .insert_test_runs_batch(&[
            mk_run(1, "job-1", "sha-1", "tests::test_alpha", "failed"),
            mk_run(2, "job-1", "sha-1", "tests::test_beta", "failed"),
        ])
        .unwrap();

    let router = build_console_api_router(store.clone());
    let resp1 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let feed1: CausalProblemsFeedResponse =
        serde_json::from_slice(&resp1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(feed1.problems.len(), 2);
    assert!(feed1
        .problems
        .iter()
        .all(|p| p.problem_id.starts_with("PROB-TEST-") && p.severity == "error"));

    // 2. One test is fixed on sha-2 while the second still fails -> drops to 1 card.
    store
        .insert_test_runs_batch(&[
            mk_run(3, "job-2", "sha-2", "tests::test_alpha", "ok"),
            mk_run(4, "job-2", "sha-2", "tests::test_beta", "failed"),
        ])
        .unwrap();
    store.invalidate_problem_cards_cache();
    let resp2 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let feed2: CausalProblemsFeedResponse =
        serde_json::from_slice(&resp2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(feed2.problems.len(), 1);
    assert!(feed2.problems[0].title.contains("tests::test_beta"));

    // 3. Second test passes on sha-3 -> drops immediately to 0 cards.
    store
        .insert_test_runs_batch(&[
            mk_run(5, "job-3", "sha-3", "tests::test_alpha", "ok"),
            mk_run(6, "job-3", "sha-3", "tests::test_beta", "ok"),
        ])
        .unwrap();
    store.invalidate_problem_cards_cache();
    let resp3 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems?window_secs=3600")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let feed3: CausalProblemsFeedResponse =
        serde_json::from_slice(&resp3.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        feed3.problems.is_empty(),
        "Fixed tests must stop alerting immediately: {:?}",
        feed3.problems
    );

    // 4. Verify SSE /api/obs/v1/events classifies RESOLVED broadcasts as `event: problem_resolved`.
    let sse_resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();
    store.broadcast_event(
        r#"{"problem_id":"PROB-TEST-jero-core-cargo-test-tests::test_beta","status":"RESOLVED","title":"Failing Test jero-core::tests::test_beta (cargo-test)"}"#,
    );
    let resolved_frame = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = sse_body.frame().await {
            if let Some(data) = frame.data_ref() {
                let text = String::from_utf8_lossy(data).into_owned();
                if text.contains("problem_resolved") {
                    return text;
                }
            }
        }
        String::new()
    })
    .await
    .expect("SSE problem_resolved timeout");
    assert!(resolved_frame.contains("event: problem_resolved"));
}

#[tokio::test]
async fn test_child_ci_context_unregistered_repos_and_synthetic_nodes_filtered_from_fleet_slos() {
    let _guard = ENV_LOCK.lock().await;
    let _restore = EnvRestoreGuard::capture(&[
        "MUOBSERVE_EXCLUDED_REPOS",
        "MUOBSERVE_RETIRED_SERVICES",
        "MUOBSERVE_MONITORING_SINCE_UNIX_NANO",
    ]);
    std::env::remove_var("MUOBSERVE_EXCLUDED_REPOS");
    std::env::remove_var("MUOBSERVE_RETIRED_SERVICES");
    std::env::remove_var("MUOBSERVE_MONITORING_SINCE_UNIX_NANO");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_796_000_000_000_000_000i64;
    let stale_ts = now_ts - 600_000_000_000; // 10 minutes ago

    // Register active fleet repos in __ar_console_registry__
    store
        .upsert_ci_state_batch(
            &[CentralJobRecord {
                job_id: "job-real-ci".into(),
                event_type: "push".into(),
                repo_name: "LMA1980/mu-ci-worker".into(),
                repo_key: "lma1980/mu-ci-worker".into(),
                clone_url: "https://github.com/LMA1980/mu-ci-worker.git".into(),
                commit_sha: "sha-real-1".into(),
                ref_name: "refs/heads/main".into(),
                branch_key: "main".into(),
                sender: "LMA1980".into(),
                queued_at_us: 1_795_999_000_000_000,
                updated_at_us: 1_795_999_100_000_000,
                status_state: "Completed".into(),
                exit_code: Some(0),
                duration_secs: Some(12),
                quality_score: Some(100),
                letter_grade: Some("A+".into()),
                coverage_pct: Some(92.0),
                benchmark_summary: None,
                tests_passed: Some(10),
                tests_total: Some(10),
                advisories_count: Some(0),
                clippy_warnings: Some(0),
                record_json: "{}".into(),
            }],
            &[],
            &[CentralSubmoduleSnapshot {
                parent_repo_key: "__ar_console_registry__".into(),
                branch_key: "console".into(),
                submodule_key: "registry".into(),
                submodule_path_key: "console".into(),
                latest_active_job_id: Some("registry".into()),
                latest_active_json: Some(
                    r#"{"fabric_rev":15,"repos":{"LMA1980/mu-ci-worker":{},"LMA1980/mu-ci-controller":{}},"retired_repos":{}}"#
                        .into(),
                ),
                latest_active_queued_us: Some(1_795_999_000_000_000),
                latest_completed_job_id: None,
                latest_completed_json: None,
                latest_completed_queued_us: None,
            }],
        )
        .unwrap();

    // Canonical cluster hosts reporting fresh host-level daemon metrics in v_metrics
    store
        .insert_metrics_batch(&[
            OtelMetricEntry {
                timestamp_unix_nano: now_ts - 5_000_000_000,
                service_name: "musentinel".into(),
                node_id: "worker-riscv64".into(),
                metric_name: "host.cpu.utilization".into(),
                metric_unit: "pct".into(),
                value_f64: 18.0,
                arch: "riscv64gc".into(),
                cpu_cluster: Some("X100".into()),
                vlen_bits: Some(256),
                memlock_used_bytes: None,
                memlock_limit_bytes: None,
                trace_id: None,
                span_id: None,
                attributes_json: "{}".into(),
            },
            OtelMetricEntry {
                timestamp_unix_nano: now_ts - 5_000_000_000,
                service_name: "mu-observable-sentinel".into(),
                node_id: "node-a".into(),
                metric_name: "host.memory.used_bytes".into(),
                metric_unit: "bytes".into(),
                value_f64: 1024.0,
                arch: "x86_64".into(),
                cpu_cluster: None,
                vlen_bits: None,
                memlock_used_bytes: None,
                memlock_limit_bytes: None,
                trace_id: None,
                span_id: None,
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();

    // Parent CI stage span + child CI test spans (both execution_context and telemetry.context)
    // plus trace-only synthetic fixture node_ids from stale test runs (>300s ago).
    store
        .insert_spans_batch(&[
            OtelSpanEntry {
                trace_id: "trace-ci-stage-parent".into(),
                span_id: "span-parent-stage".into(),
                parent_span_id: None,
                service_name: "mu-ci-worker".into(),
                node_id: "worker-riscv64".into(),
                span_name: "ci.stage.test-check".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: now_ts - 2_000_000_000,
                end_time_unix_nano: now_ts - 100_000_000,
                duration_ns: 1_900_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: r#"{"job_id":"job-real-ci","stage_id":"test-check"}"#.into(),
            },
            OtelSpanEntry {
                trace_id: "trace-ci-stage-parent".into(),
                span_id: "span-child-err".into(),
                parent_span_id: Some("span-parent-stage".into()),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-riscv64".into(),
                span_name: "stage.execute".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: now_ts - 1_500_000_000,
                end_time_unix_nano: now_ts - 500_000_000,
                duration_ns: 1_000_000_000,
                status_code: "ERROR".into(),
                status_message: Some("negative test expected failure".into()),
                attributes_json: r#"{"execution_context":"ci_stage_child","fixture_node_id":"test-node-m3","fixture_repo_name":"owner/test-repo","fixture_job_id":"j1","repo_name":"LMA1980/mu-ci-worker"}"#.into(),
            },
            OtelSpanEntry {
                trace_id: "trace-ci-stage-parent".into(),
                span_id: "span-grandchild-err".into(),
                parent_span_id: Some("span-child-err".into()),
                service_name: "synthetic-test-svc".into(),
                node_id: "worker-riscv64".into(),
                span_name: "rpc.call".into(),
                span_kind: "CLIENT".into(),
                start_time_unix_nano: now_ts - 1_400_000_000,
                end_time_unix_nano: now_ts - 600_000_000,
                duration_ns: 800_000_000,
                status_code: "ERROR".into(),
                status_message: Some("simulated downstream error".into()),
                attributes_json: r#"{"telemetry.context":"ci_stage_child","fixture_node_id":"worker-n100-test","fixture_repo_name":"owner/test-repo","fixture_job_id":"j1"}"#.into(),
            },
            // Unregistered fixture repo span without execution_context and stale synthetic node_id
            OtelSpanEntry {
                trace_id: "trace-fixture-stale".into(),
                span_id: "span-fixture-stale".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "bench-node-worker".into(),
                span_name: "GET /test/fixture".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: stale_ts - 900_000_000,
                end_time_unix_nano: stale_ts,
                duration_ns: 900_000_000,
                status_code: "ERROR".into(),
                status_message: Some("synthetic repo error".into()),
                attributes_json: r#"{"repo_name":"owner/test-repo"}"#.into(),
            },
            // Trace-only synthetic node_id (>300s stale)
            OtelSpanEntry {
                trace_id: "trace-only-synthetic-node".into(),
                span_id: "span-only-synthetic-node".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "test-worker".into(),
                span_name: "GET /healthz".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: stale_ts - 5_000_000,
                end_time_unix_nano: stale_ts,
                duration_ns: 5_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            },
        ])
        .unwrap();

    // Child-context & unmonitored-repo ERROR/FATAL panic logs
    store
        .insert_logs_batch(&[
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 400_000_000,
                trace_id: "trace-ci-stage-parent".into(),
                span_id: "span-child-err".into(),
                severity_number: 21,
                severity_text: "FATAL".into(),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-riscv64".into(),
                body: "simulated panic in child CI unit test".into(),
                attributes_json:
                    r#"{"execution_context":"ci_stage_child","fixture_node_id":"test-node-m3"}"#
                        .into(),
                job_id: None,
                stage_id: None,
            },
            OtelLogEntry {
                timestamp_unix_nano: now_ts - 300_000_000,
                trace_id: "trace-fixture-stale".into(),
                span_id: "span-fixture-stale".into(),
                severity_number: 17,
                severity_text: "ERROR".into(),
                service_name: "mu-ci-controller".into(),
                node_id: "storage-node".into(),
                body: "crash fixture log from unregistered repo".into(),
                attributes_json: r#"{"repo_name":"owner/test-repo"}"#.into(),
                job_id: None,
                stage_id: None,
            },
        ])
        .unwrap();

    // Unregistered fixture repo failing test & regressed benchmark
    store
        .insert_test_runs_batch(&[TestCaseRunEntry {
            job_id: "j1".into(),
            repo_key: "owner/test-repo".into(),
            branch_key: "main".into(),
            commit_sha: "sha-fixture".into(),
            crate_name: "fixture-crate".into(),
            test_binary: "cargo-test".into(),
            test_name: "test_fixture_failure".into(),
            status: "failed".into(),
            duration_ms: 4.0,
            failure_summary: Some("synthetic failure".into()),
            timestamp_unix_nano: now_ts - 100_000_000,
            node_id: "test-node".into(),
            arch: "x86_64".into(),
        }])
        .unwrap();
    seed_bench_regression(&store, "owner/test-repo", "fixture-crate", now_ts);

    // 1. Zero false PROB-CAUSAL-* problems
    let causal = compute_causal_problems(&store, 3600, Some(now_ts)).unwrap();
    assert!(
        causal.is_empty(),
        "child CI context and unregistered fixture repos must yield 0 causal problems: {causal:?}"
    );

    // 2. Zero false PROB-HEARTBEAT-*, PROB-ERRORS-*, PROB-LATENCY-*, PROB-CANARY-*, PROB-TEST-*, PROB-BENCH-*
    let det = evaluate_deterministic_problems(&store, 3600, Some(now_ts)).unwrap();
    assert!(
        det.problems.is_empty(),
        "expected 0 deterministic problems, got: {:?}",
        det.problems
    );

    // 3. Smartscape topology excludes synthetic service/host from child/unmonitored spans
    let topo = compute_smartscape_topology(&store, 3600, Some(now_ts)).unwrap();
    assert!(
        !topo.services.iter().any(|s| s.name == "synthetic-test-svc"),
        "child-context service must not enter Smartscape: {:?}",
        topo.services
    );
    assert!(
        !topo
            .hosts
            .iter()
            .any(|h| h.name == "bench-node-worker" || h.name == "test-node-m3"),
        "unmonitored fixture hosts must not enter Smartscape: {:?}",
        topo.hosts
    );
    let worker_svc = topo
        .services
        .iter()
        .find(|s| s.name == "mu-ci-worker")
        .expect("parent mu-ci-worker present");
    assert_eq!(worker_svc.error_count, 0);
    assert_eq!(worker_svc.health_state, "healthy");

    // 4. Canary SLO passes (ignores child-context & unregistered-repo errors/panics)
    let slo_worker = evaluate_canary_slo(
        &store,
        &CanarySloAssertionRequest {
            request_id: "slo-child-ci".into(),
            service_name: "mu-ci-worker".into(),
            candidate_digest: "sha256:worker".into(),
            node_id: "worker-riscv64".into(),
            bake_window_secs: 60,
            max_error_logs: 0,
            max_p99_latency_ms: 100.0,
        },
        Some(now_ts),
    )
    .unwrap();
    assert!(
        slo_worker.healthy,
        "unexpected SLO breach: {}",
        slo_worker.reason
    );
    assert!(!slo_worker.taint_recommended);

    let slo_ctrl = evaluate_canary_slo(
        &store,
        &CanarySloAssertionRequest {
            request_id: "slo-unreg-repo".into(),
            service_name: "mu-ci-controller".into(),
            candidate_digest: "sha256:ctrl".into(),
            node_id: String::new(),
            bake_window_secs: 3600,
            max_error_logs: 0,
            max_p99_latency_ms: 100.0,
        },
        Some(now_ts),
    )
    .unwrap();
    assert!(
        slo_ctrl.healthy,
        "unexpected SLO breach: {}",
        slo_ctrl.reason
    );

    // 5. PurePath waterfall preserves full W3C hierarchy and fixture attributes
    let pp = compute_purepath_waterfall(&store, "trace-ci-stage-parent")
        .unwrap()
        .expect("PurePath waterfall exists");
    assert_eq!(pp.span_count, 3);
    let child_node = pp
        .spans
        .iter()
        .find(|s| s.span_id == "span-child-err")
        .expect("child span rendered");
    assert_eq!(child_node.depth, 1);
    assert_eq!(
        child_node.parent_span_id.as_deref(),
        Some("span-parent-stage")
    );
    assert_eq!(
        child_node.attributes["fixture_node_id"],
        json!("test-node-m3")
    );
    assert_eq!(
        child_node.attributes["fixture_repo_name"],
        json!("owner/test-repo")
    );
    assert_eq!(child_node.attributes["fixture_job_id"], json!("j1"));

    let grandchild_node = pp
        .spans
        .iter()
        .find(|s| s.span_id == "span-grandchild-err")
        .expect("grandchild span rendered");
    assert_eq!(grandchild_node.depth, 2);
    assert_eq!(
        grandchild_node.attributes["fixture_node_id"],
        json!("worker-n100-test")
    );

    // 6. 100% telemetry row retention verified across all DuckDB views
    assert_eq!(store.count_rows("v_traces").unwrap(), 5);
    assert_eq!(store.count_rows("v_logs").unwrap(), 2);
    assert_eq!(store.count_rows("v_metrics").unwrap(), 2);
    assert_eq!(store.count_rows("v_tests").unwrap(), 1);
    assert_eq!(store.count_rows("v_benchmarks").unwrap(), 6);
    assert_eq!(store.count_rows("v_jobs_history").unwrap(), 1);
}
