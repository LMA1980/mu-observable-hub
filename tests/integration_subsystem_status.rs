// SPDX-License-Identifier: AGPL-3.0-only
//! Integration tests for Unified 7-Subsystem Operational Status (`#88`),
//! Maintenance Overrides, SSE streaming, Anonymous Read Policy, and SLO Problem Suppression (`#89`).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use mu_auth::{RoleLeases, HEADER_FORWARDED_USER, HEADER_PROXY_SECRET};
use mu_observable_hub::{
    build_console_api_router, build_console_api_router_with_auth, AuthContext, AuthRejection,
    CausalProblemsFeedResponse, HotDuckDbStore, IngressEngine, MuAuthFolioVerifier,
    ObsAuthVerifier, ObsPermission, PlatformSubsystemId, SubsystemHealthState,
    SubsystemMaintenanceRequest, SubsystemOverrideMode, SubsystemStatusDto,
    SubsystemStatusRegistry, SubsystemsStatusResponse,
};
use mu_observable_ipc::OtelSpanEntry;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

fn seed_problem_span(store: &HotDuckDbStore, trace_id: &str, service: &str, now_ts: i64) {
    store
        .insert_spans_batch(&[OtelSpanEntry {
            trace_id: trace_id.to_string(),
            span_id: format!("span-{trace_id}"),
            parent_span_id: None,
            service_name: service.to_string(),
            node_id: "worker-riscv64.example.invalid".to_string(),
            span_name: format!("{service}.op"),
            span_kind: "SERVER".to_string(),
            start_time_unix_nano: now_ts - 900_000_000,
            end_time_unix_nano: now_ts,
            duration_ns: 900_000_000, // 900 ms > p95 SLO threshold
            status_code: "ERROR".to_string(),
            status_message: Some(format!("SLO failure simulated on {service}")),
            attributes_json: r#"{"http.status_code":503}"#.to_string(),
        }])
        .expect("insert problem span");
}

#[tokio::test]
async fn test_subsystems_status_route_mounts_and_auto_live_defaults() {
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let router = build_console_api_router(store);

    for path in [
        "/api/obs/v1/status/subsystems",
        "/api/v1/status/subsystems",
        "/api/observe/status/subsystems",
        "/api/status/subsystems",
        "/api/v1/console/status/subsystems",
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("GET subsystems");
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: SubsystemsStatusResponse = serde_json::from_slice(&body).expect("JSON DTO");
        assert_eq!(parsed.total, 7);
        assert_eq!(parsed.subsystems.len(), 7);
        assert_eq!(parsed.overall_state, SubsystemHealthState::Live);
        assert_eq!(parsed.maintenance_active_count, 0);

        let ids: Vec<&str> = parsed.subsystems.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "ci",
                "cd",
                "ab_deploy",
                "repository",
                "observability",
                "model_runner",
                "platform"
            ]
        );
        for sub in &parsed.subsystems {
            assert_eq!(sub.mode, SubsystemOverrideMode::Auto);
            assert_eq!(sub.mode_label, "Auto (Live Probe)");
            assert_eq!(sub.state, SubsystemHealthState::Live);
            // Anonymous caller with system:status.read receives redacted generic text
            assert_eq!(sub.summary, "Operational");
            assert_eq!(sub.updated_by, None);
        }
    }
}

#[tokio::test]
async fn test_subsystems_anonymous_lockdown_returns_401() {
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    let locked_auth: Arc<dyn ObsAuthVerifier> =
        Arc::new(MuAuthFolioVerifier::with_anonymous_policy(false, false));
    let router = build_console_api_router_with_auth(store.clone(), ingress.clone(), locked_auth);

    for path in [
        "/api/obs/v1/status/subsystems",
        "/api/obs/v1/problems",
        "/api/obs/v1/smartscape",
        "/api/obs/v1/logs",
        "/api/obs/v1/traces",
        "/api/obs/v1/metrics",
        "/api/obs/v1/store/status",
        "/api/obs/v1/ingress/routes",
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path={path}");
    }

    let strictly_locked: Arc<dyn ObsAuthVerifier> =
        Arc::new(MuAuthFolioVerifier::locked_down(Some("edge-secret-lock")));
    let strict_router = build_console_api_router_with_auth(store, ingress, strictly_locked);
    let resp = strict_router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_maintenance_overrides_five_states_auth_sse_redaction_and_clear() {
    let _guard = ENV_LOCK.lock().await;
    let prev = std::env::var("MUOBSERVE_INGRESS_ADMIN_TOKEN").ok();
    std::env::set_var("MUOBSERVE_INGRESS_ADMIN_TOKEN", "ops-maint-secret-token");

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let mut sse_rx = store.subscribe_events();
    let router = build_console_api_router(store);

    // 1. Unauthenticated maintenance PUT must fail closed with 401
    let unauth_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "state": "in-maintenance" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Invalid state -> 400, unknown subsystem -> 404
    let bad_state_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header("authorization", "Bearer ops-maint-secret-token")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "state": "bogus-state" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state_resp.status(), StatusCode::BAD_REQUEST);

    let unknown_sub_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/unknown-sub/maintenance")
                .header("authorization", "Bearer ops-maint-secret-token")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "state": "in-maintenance" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_sub_resp.status(), StatusCode::NOT_FOUND);

    // 3. Test all 5 states with sensitive strings redacted by PrivacyRedactor
    for target_state in [
        "in-maintenance",
        "partial-maintenance",
        "offline",
        "degraded",
        "live",
    ] {
        let put_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/obs/v1/status/subsystems/model_runner/maintenance")
                    .header("authorization", "Bearer ops-maint-secret-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "state": target_state,
                            "summary": "Node 10.42.19.8 reboot Authorization: Bearer secret_token_999 /Users/op/key",
                            "duration_secs": 300
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK, "state={target_state}");
        let body = put_resp.into_body().collect().await.unwrap().to_bytes();
        let dto: SubsystemStatusDto = serde_json::from_slice(&body).unwrap();
        assert_eq!(dto.id, PlatformSubsystemId::ModelRunner);
        assert_eq!(dto.state.as_str(), target_state);
        assert_eq!(dto.mode, SubsystemOverrideMode::Manual);
        assert_eq!(dto.mode_label, "Manual Override");
        assert!(!dto.summary.contains("10.42.19.8"));
        assert!(!dto.summary.contains("secret_token_999"));
        assert!(!dto.summary.contains("/Users/op"));
        assert!(dto.expires_at_ms.is_some());

        // Verify SSE broadcast event arrived with `subsystem_status_changed`
        let raw_ev = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
            .await
            .expect("SSE timeout")
            .expect("SSE broadcast");
        let ev_val: Value = serde_json::from_str(&raw_ev).unwrap();
        assert_eq!(ev_val["subsystem_status_changed"], Value::Bool(true));
        assert_eq!(ev_val["subsystem"], json!("model_runner"));
        assert_eq!(ev_val["state"], json!(target_state));
    }

    // 4. Authenticated GET sees full (privacy-redacted) summary; anonymous GET sees generic summary
    let auth_get = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .header("authorization", "Bearer ops-maint-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_get.status(), StatusCode::OK);
    let auth_snap: SubsystemsStatusResponse =
        serde_json::from_slice(&auth_get.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let mr_auth = auth_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::ModelRunner)
        .unwrap();
    assert!(mr_auth.summary.contains("reboot"));
    assert_eq!(mr_auth.updated_by.as_deref(), Some("operator-token"));

    // 5. Clear override back to "Auto (Live Probe)" via PUT {"mode": "auto"}
    let clear_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/model_runner/maintenance")
                .header("authorization", "Bearer ops-maint-secret-token")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "mode": "auto" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), StatusCode::OK);
    let cleared: SubsystemStatusDto =
        serde_json::from_slice(&clear_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(cleared.mode, SubsystemOverrideMode::Auto);
    assert_eq!(cleared.mode_label, "Auto (Live Probe)");
    assert_eq!(cleared.expires_at_ms, None);

    match prev {
        Some(v) => std::env::set_var("MUOBSERVE_INGRESS_ADMIN_TOKEN", v),
        None => std::env::remove_var("MUOBSERVE_INGRESS_ADMIN_TOKEN"),
    }
}

#[tokio::test]
async fn test_maintenance_window_suppresses_and_tags_slo_problems_and_sse() {
    let _guard = ENV_LOCK.lock().await;
    let prev = std::env::var("MUOBSERVE_INGRESS_ADMIN_TOKEN").ok();
    std::env::set_var("MUOBSERVE_INGRESS_ADMIN_TOKEN", "ops-maint-secret-token");

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("maint_slo.duckdb");
    let store = HotDuckDbStore::open(Some(&db_path), None).expect("open store");
    let now_ts = 1_700_000_500_000_000_000i64;

    seed_problem_span(&store, "trace-ci-fail", "actionrunner-controller", now_ts);
    seed_problem_span(&store, "trace-repo-fail", "muregist", now_ts);
    seed_problem_span(&store, "trace-cd-fail", "muconde-controller", now_ts);

    let router = build_console_api_router(store.clone());

    // Baseline: all 3 services show open problems
    let base_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(base_resp.status(), StatusCode::OK);
    let base_feed: CausalProblemsFeedResponse =
        serde_json::from_slice(&base_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(base_feed.open_count, 3);
    assert_eq!(base_feed.suppressed_count, 0);

    // Put CI -> in-maintenance, Repository -> partial-maintenance
    for (sub, state) in [
        ("ci", "in-maintenance"),
        ("repository", "partial-maintenance"),
    ] {
        let r = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/obs/v1/status/subsystems/{sub}/maintenance"))
                    .header("authorization", "Bearer ops-maint-secret-token")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "state": state }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Verify GET /api/obs/v1/problems suppresses CI and tags Repository while CD remains active
    let maint_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let maint_feed: CausalProblemsFeedResponse =
        serde_json::from_slice(&maint_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(maint_feed.suppressed_count, 1);
    assert_eq!(maint_feed.open_count, 2);
    assert_eq!(maint_feed.total, 2);
    assert_eq!(
        maint_feed.suppressed_problems[0].impacted_entity,
        "actionrunner-controller"
    );
    assert_eq!(
        maint_feed.suppressed_problems[0].maintenance_suppressed,
        Some(true)
    );
    assert_eq!(
        maint_feed.suppressed_problems[0]
            .maintenance_subsystem
            .as_deref(),
        Some("ci")
    );

    let repo_card = maint_feed
        .problems
        .iter()
        .find(|p| p.impacted_entity == "muregist")
        .expect("repository problem remains visible under partial-maintenance");
    assert_eq!(
        repo_card.maintenance_state.as_deref(),
        Some("partial-maintenance")
    );
    assert_eq!(
        repo_card.maintenance_subsystem.as_deref(),
        Some("repository")
    );
    assert_eq!(repo_card.maintenance_suppressed, Some(false));

    let cd_card = maint_feed
        .problems
        .iter()
        .find(|p| p.impacted_entity == "muconde-controller")
        .expect("CD problem remains untagged");
    assert_eq!(cd_card.maintenance_state, None);

    // Verify /api/obs/v1/events initial SSE snapshot excludes suppressed CI problem_opened
    // AND classifies subsystem_status_changed broadcast events properly
    let sse_resp = router
        .clone()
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
    let mut body = sse_resp.into_body();
    let mut frames_text = String::new();
    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("SSE initial frame timeout")
            .expect("SSE stream present")
            .expect("SSE chunk ok");
        if let Some(data) = frame.data_ref() {
            frames_text.push_str(&String::from_utf8_lossy(data));
        }
    }
    assert!(
        !frames_text.contains("actionrunner-controller"),
        "Suppressed in-maintenance subsystem problem must not emit initial problem_opened SSE: {frames_text}"
    );
    assert!(frames_text.contains("event: problem_opened"));

    // Clear CI via DELETE and trigger transition SSE event on an active stream
    let del_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header("authorization", "Bearer ops-maint-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    // Read next SSE event emitted by DELETE clear -> must carry `event: subsystem_status_changed`
    let live_ev = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(Ok(frame)) = body.frame().await {
                if let Some(data) = frame.data_ref() {
                    let s = String::from_utf8_lossy(data).into_owned();
                    if s.contains("subsystem_status_changed") {
                        return s;
                    }
                }
            }
        }
    })
    .await
    .expect("SSE subsystem_status_changed timeout");
    assert!(live_ev.contains("event: subsystem_status_changed"));
    assert!(live_ev.contains("Auto (Live Probe)"));

    // Verify cleared CI problem immediately restores in GET /api/obs/v1/problems
    let restored_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/problems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let restored_feed: CausalProblemsFeedResponse = serde_json::from_slice(
        &restored_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(restored_feed.open_count, 3);
    assert_eq!(restored_feed.suppressed_count, 0);

    // Verify DuckDB persistence across registry re-hydration (repository is still partial-maintenance)
    drop(router);
    let rehydrated = SubsystemStatusRegistry::new(store);
    let snap = rehydrated.snapshot(&[], false, None);
    let repo_status = snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Repository)
        .unwrap();
    assert_eq!(repo_status.state, SubsystemHealthState::PartialMaintenance);
    assert_eq!(repo_status.mode, SubsystemOverrideMode::Manual);

    // Verify clean validation of SubsystemMaintenanceRequest helper usage
    let _ = SubsystemMaintenanceRequest::default();

    match prev {
        Some(v) => std::env::set_var("MUOBSERVE_INGRESS_ADMIN_TOKEN", v),
        None => std::env::remove_var("MUOBSERVE_INGRESS_ADMIN_TOKEN"),
    }
}

fn epoch_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

#[tokio::test]
async fn test_mu_auth_public_status_only_redacts_and_locks_down_obs_and_writes() {
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    let verifier = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-1",
    )));
    verifier.bind_principal(
        "ops-admin",
        1,
        &["viewer", "platform-admin"],
        RoleLeases::default(),
    );
    verifier
        .activate_timed_role("ops-admin", "platform-admin", true, epoch_ms_now())
        .expect("timed lease activated");

    let auth: Arc<dyn ObsAuthVerifier> = verifier;
    let router = build_console_api_router_with_auth(store, ingress, auth);

    // Authenticated platform-admin sets an override with sensitive summary text
    let put_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-1")
                .header(HEADER_FORWARDED_USER, "ops-admin")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "state": "in-maintenance",
                        "summary": "Node 192.0.2.9 maintenance Authorization: Bearer supersecret",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    // Anonymous caller has only folio:system:status -> 200 OK with generic redacted summary
    let anon_status = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_status.status(), StatusCode::OK);
    let snap: SubsystemsStatusResponse =
        serde_json::from_slice(&anon_status.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let ci = snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Ci)
        .unwrap();
    assert_eq!(ci.state, SubsystemHealthState::InMaintenance);
    assert_eq!(ci.summary, "Scheduled maintenance in progress");
    assert_eq!(ci.updated_by, None);

    // Anonymous observability read & mutation endpoints must fail closed (401)
    for (method, path) in [
        ("GET", "/api/obs/v1/problems"),
        ("GET", "/api/obs/v1/smartscape"),
        ("GET", "/api/obs/v1/logs"),
        ("GET", "/api/obs/v1/traces"),
        ("GET", "/api/obs/v1/metrics"),
        ("GET", "/api/obs/v1/store/status"),
        ("GET", "/api/obs/v1/ingress/routes"),
        ("POST", "/api/obs/v1/ingress/routes"),
        ("POST", "/api/obs/v1/ingress/tls"),
        ("PUT", "/api/obs/v1/status/subsystems/ci/maintenance"),
    ] {
        let mut req_builder = Request::builder().method(method).uri(path);
        if method == "POST" || method == "PUT" {
            req_builder = req_builder.header("content-type", "application/json");
        }
        let body = if method == "POST" || method == "PUT" {
            Body::from("{}")
        } else {
            Body::empty()
        };
        let resp = router
            .clone()
            .oneshot(req_builder.body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(resp.headers().contains_key("www-authenticate"));
    }
}

#[tokio::test]
async fn test_mu_auth_edge_proxy_folios_passkey_and_timed_leases() {
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    let verifier = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-2",
    )));

    verifier.bind_principal(
        "nopasskey",
        0,
        &["viewer", "ingress-admin", "platform-admin"],
        RoleLeases::default(),
    );
    verifier.bind_principal("viewer-only", 1, &["viewer"], RoleLeases::default());
    verifier.bind_principal(
        "ingress-op",
        1,
        &["viewer", "ingress-admin"],
        RoleLeases::default(),
    );
    verifier
        .enable_elective_role("ingress-op", "ingress-admin")
        .expect("elective ingress-admin enabled");

    verifier.bind_principal(
        "platform-op",
        1,
        &["viewer", "platform-admin"],
        RoleLeases::default(),
    );
    verifier
        .activate_timed_role("platform-op", "platform-admin", true, epoch_ms_now())
        .expect("timed platform-admin activated");

    let auth: Arc<dyn ObsAuthVerifier> = verifier;
    let router = build_console_api_router_with_auth(store, ingress, auth);

    // 1. Spoofed x-forwarded-user without valid edge proxy secret fails closed
    for secret_opt in [None, Some("wrong-secret")] {
        let mut builder = Request::builder()
            .method("GET")
            .uri("/api/obs/v1/problems")
            .header(HEADER_FORWARDED_USER, "viewer-only");
        if let Some(secret) = secret_opt {
            builder = builder.header(HEADER_PROXY_SECRET, secret);
        }
        let resp = router
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 2. Authenticated account with 0 Passkeys must fail closed (even on system:status.read)
    for uri in ["/api/obs/v1/status/subsystems", "/api/obs/v1/problems"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(HEADER_PROXY_SECRET, "edge-secret-2")
                    .header(HEADER_FORWARDED_USER, "nopasskey")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
    }

    // 3. Viewer reads all observability feeds (200) but cannot mutate ingress or maintenance (401)
    for uri in [
        "/api/obs/v1/problems",
        "/api/obs/v1/smartscape",
        "/api/obs/v1/traces",
        "/api/obs/v1/logs",
        "/api/obs/v1/metrics",
        "/api/obs/v1/store/status",
        "/api/obs/v1/ingress/routes",
        "/api/obs/v1/status/subsystems",
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(HEADER_PROXY_SECRET, "edge-secret-2")
                    .header(HEADER_FORWARDED_USER, "viewer-only")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "viewer uri={uri}");
    }

    let viewer_maint_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-2")
                .header(HEADER_FORWARDED_USER, "viewer-only")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "state": "in-maintenance" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_maint_put.status(), StatusCode::UNAUTHORIZED);

    // 4. ingress-op can create ingress routes (201) but cannot modify maintenance (401)
    let create_route = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/obs/v1/ingress/routes")
                .header(HEADER_PROXY_SECRET, "edge-secret-2")
                .header(HEADER_FORWARDED_USER, "ingress-op")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "route_id": "folio-route-1",
                        "path_prefix": "/svc",
                        "upstream_url": "https://203.0.113.10:8443",
                        "service_name": "svc-a",
                        "strip_prefix": true,
                        "auth_required": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_route.status(), StatusCode::CREATED);

    let ingress_maint_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-2")
                .header(HEADER_FORWARDED_USER, "ingress-op")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "state": "in-maintenance" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingress_maint_put.status(), StatusCode::UNAUTHORIZED);

    // 5. platform-op with timed lease can set and clear maintenance (200) and cannot create ingress routes (401)
    let platform_maint_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-2")
                .header(HEADER_FORWARDED_USER, "platform-op")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "state": "degraded", "summary": "Queue backlog elevated" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(platform_maint_put.status(), StatusCode::OK);
    let dto: SubsystemStatusDto = serde_json::from_slice(
        &platform_maint_put
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(dto.updated_by.as_deref(), Some("platform-op"));

    let platform_maint_del = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-2")
                .header(HEADER_FORWARDED_USER, "platform-op")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(platform_maint_del.status(), StatusCode::OK);

    let platform_ingress_post = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/obs/v1/ingress/routes")
                .header(HEADER_PROXY_SECRET, "edge-secret-2")
                .header(HEADER_FORWARDED_USER, "platform-op")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "route_id": "folio-route-denied",
                        "path_prefix": "/denied",
                        "upstream_url": "https://203.0.113.10:8443"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(platform_ingress_post.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_ingress_proxy_request_mu_auth_edge_and_spoofing() {
    let _guard = ENV_LOCK.lock().await;
    let prev_proxy = std::env::var("MUOBSERVE_PROXY_SECRET").ok();
    std::env::set_var("MUOBSERVE_PROXY_SECRET", "ingress-edge-secret");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = stream.shutdown().await;
        }
    });

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let engine = IngressEngine::new(store, "node-a".into());
    engine.add_route(
        "r-edge",
        "/proxy-test",
        &format!("http://127.0.0.1:{}", addr.port()),
        "test-svc",
        true,
        true,
    );

    // Unauthenticated -> 401
    let unauth = engine
        .proxy_request(
            Request::builder()
                .method("GET")
                .uri("/proxy-test/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Spoofed x-forwarded-user without valid x-proxy-secret -> 401
    let spoofed = engine
        .proxy_request(
            Request::builder()
                .method("GET")
                .uri("/proxy-test/ping")
                .header(HEADER_FORWARDED_USER, "admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoofed.status(), StatusCode::UNAUTHORIZED);

    let wrong_secret = engine
        .proxy_request(
            Request::builder()
                .method("GET")
                .uri("/proxy-test/ping")
                .header(HEADER_PROXY_SECRET, "wrong-secret")
                .header(HEADER_FORWARDED_USER, "admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_secret.status(), StatusCode::UNAUTHORIZED);

    // Valid mu-auth edge headers -> proxies to upstream 200 OK
    let authed = engine
        .proxy_request(
            Request::builder()
                .method("GET")
                .uri("/proxy-test/ping")
                .header(HEADER_PROXY_SECRET, "ingress-edge-secret")
                .header(HEADER_FORWARDED_USER, "admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);

    let _ = server_task.await;

    match prev_proxy {
        Some(v) => std::env::set_var("MUOBSERVE_PROXY_SECRET", v),
        None => std::env::remove_var("MUOBSERVE_PROXY_SECRET"),
    }
}

#[tokio::test]
async fn test_sse_obs_events_folio_authorization_and_per_event_filtering() {
    use chrono::Utc;
    use mu_observable_ipc::OtelLogEntry;

    // Seed an active SLO problem and a store so `problem_opened` would emit if permitted.
    let now_ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    seed_problem_span(&store, "trace-sse-prob-1", "muconde-controller", now_ts);
    let ingress = IngressEngine::new(store.clone(), "node-a".into());

    // 1. `locked_down`: anonymous caller has zero folios -> 401 Unauthorized on GET /api/obs/v1/events
    let locked_verifier: Arc<dyn ObsAuthVerifier> =
        Arc::new(MuAuthFolioVerifier::locked_down(Some("edge-secret-sse")));
    let locked_router =
        build_console_api_router_with_auth(store.clone(), ingress.clone(), locked_verifier);
    let locked_resp = locked_router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        locked_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(locked_resp.headers().contains_key("www-authenticate"));

    // 2. `public_status_only` + authenticated `platform-admin`-only principal
    let verifier = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-sse",
    )));
    verifier.bind_principal("plat-only", 1, &["platform-admin"], RoleLeases::default());
    verifier
        .activate_timed_role("plat-only", "platform-admin", true, epoch_ms_now())
        .expect("timed lease activated");
    let auth: Arc<dyn ObsAuthVerifier> = verifier;
    let router = build_console_api_router_with_auth(store.clone(), ingress, auth);

    // 2a. Anonymous `public_status_only` -> 200 OK text/event-stream; omits `problem_opened` & `log_entry`;
    // redacts `subsystem_status_changed` summary.
    let anon_sse = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_sse.status(), StatusCode::OK);
    let mut anon_body = anon_sse.into_body();

    // 2b. Authenticated principal with `viewer` baseline + `platform-admin` -> 200 OK text/event-stream;
    // receives initial `problem_opened`, live `log_entry`, and unredacted `subsystem_status_changed`.
    let plat_sse = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/events")
                .header(HEADER_PROXY_SECRET, "edge-secret-sse")
                .header(HEADER_FORWARDED_USER, "plat-only")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plat_sse.status(), StatusCode::OK);
    let mut plat_body = plat_sse.into_body();

    // Give spawned/initial stream tasks a tick, then emit a `log_entry` (delivered only to `plat_body`,
    // omitted for `anon_body`) followed by a maintenance change (delivered to both, redacted only for anon).
    tokio::task::yield_now().await;
    store
        .insert_logs(&[OtelLogEntry {
            timestamp_unix_nano: now_ts,
            trace_id: "trace-sse-log-1".into(),
            span_id: "span-sse-log-1".into(),
            severity_number: 9,
            severity_text: "INFO".into(),
            service_name: "actionrunner-controller".into(),
            node_id: "node-a".into(),
            body: "secret internal log message".into(),
            attributes_json: "{}".into(),
            job_id: None,
            stage_id: None,
        }])
        .expect("insert log");

    let put_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-sse")
                .header(HEADER_FORWARDED_USER, "plat-only")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "state": "in-maintenance",
                        "summary": "Operator window internal note for ci maintenance"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    let anon_frame = tokio::time::timeout(Duration::from_secs(2), anon_body.frame())
        .await
        .expect("anon SSE frame timeout")
        .expect("anon SSE stream open")
        .expect("anon SSE chunk ok");
    let anon_text = String::from_utf8_lossy(anon_frame.data_ref().expect("data bytes")).to_string();
    assert!(
        anon_text.contains("event: subsystem_status_changed"),
        "expected subsystem_status_changed frame, got: {anon_text}"
    );
    assert!(
        anon_text.contains("Scheduled maintenance in progress"),
        "expected redacted generic summary, got: {anon_text}"
    );
    assert!(
        !anon_text.contains("Operator window internal note"),
        "anonymous stream leaked raw operator summary: {anon_text}"
    );
    assert!(
        !anon_text.contains("problem_opened") && !anon_text.contains("log_entry"),
        "anonymous status-only stream leaked restricted events: {anon_text}"
    );

    let mut plat_frames = Vec::with_capacity(3);
    for idx in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(2), plat_body.frame())
            .await
            .unwrap_or_else(|_| panic!("plat SSE frame {idx} timeout"))
            .expect("plat SSE stream open")
            .expect("plat SSE chunk ok");
        plat_frames
            .push(String::from_utf8_lossy(frame.data_ref().expect("data bytes")).to_string());
    }
    assert!(
        plat_frames[0].contains("event: problem_opened")
            && plat_frames[0].contains("PROB-CAUSAL-muconde-controller-muconde-controller"),
        "expected initial problem_opened frame, got: {}",
        plat_frames[0]
    );
    assert!(
        plat_frames[1].contains("event: log_entry")
            && plat_frames[1].contains("secret internal log message"),
        "expected live log_entry frame, got: {}",
        plat_frames[1]
    );
    assert!(
        plat_frames[2].contains("event: subsystem_status_changed")
            && plat_frames[2].contains("Operator window internal note for ci maintenance"),
        "expected unredacted subsystem_status_changed frame, got: {}",
        plat_frames[2]
    );

    // 3. Authenticated principal with ONLY `system:status.read` + `platform:maintenance.*`
    // (no `obs:problems.read` or `obs:logs.read`) -> `authorize_http_any_read` falls through cleanly
    // and SSE delivers unredacted `subsystem_status_changed` while omitting `problem_opened` and `log_entry`.
    struct PlatformStatusOnlyVerifier;

    impl ObsAuthVerifier for PlatformStatusOnlyVerifier {
        fn authorize(
            &self,
            _headers: &axum::http::HeaderMap,
            permission: ObsPermission,
        ) -> Result<AuthContext, AuthRejection> {
            const GRANTED: [&str; 3] = [
                "system:status.read",
                "platform:maintenance.read",
                "platform:maintenance.write",
            ];
            if !GRANTED.contains(&permission.as_str()) {
                return Err(AuthRejection {
                    message: "Unauthorized: missing required folio",
                    realm: "mu-observe",
                });
            }
            Ok(AuthContext {
                authenticated: true,
                is_anonymous: false,
                subject: Some("plat-status-only".into()),
                folios: vec!["folio:system:status".into(), "folio:platform:admin".into()],
                granted_policies: GRANTED.iter().map(|s| (*s).to_string()).collect(),
            })
        }
    }

    let plat_only_router = build_console_api_router_with_auth(
        store.clone(),
        IngressEngine::new(store.clone(), "node-a".into()),
        Arc::new(PlatformStatusOnlyVerifier),
    );
    let plat_only_sse = plat_only_router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plat_only_sse.status(), StatusCode::OK);
    let mut plat_only_body = plat_only_sse.into_body();

    tokio::task::yield_now().await;
    store
        .insert_logs(&[OtelLogEntry {
            timestamp_unix_nano: now_ts + 1_000_000,
            trace_id: "trace-sse-log-2".into(),
            span_id: "span-sse-log-2".into(),
            severity_number: 9,
            severity_text: "INFO".into(),
            service_name: "actionrunner-controller".into(),
            node_id: "node-a".into(),
            body: "secret internal log message 2".into(),
            attributes_json: "{}".into(),
            job_id: None,
            stage_id: None,
        }])
        .expect("insert second log");

    let plat_only_put = plat_only_router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/ci/maintenance")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "state": "in-maintenance",
                        "summary": "Operator window internal note for ci maintenance"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plat_only_put.status(), StatusCode::OK);

    let plat_only_frame = tokio::time::timeout(Duration::from_secs(2), plat_only_body.frame())
        .await
        .expect("plat-only SSE frame timeout")
        .expect("plat-only SSE stream open")
        .expect("plat-only SSE chunk ok");
    let plat_only_text =
        String::from_utf8_lossy(plat_only_frame.data_ref().expect("data bytes")).to_string();
    assert!(
        plat_only_text.contains("event: subsystem_status_changed"),
        "expected subsystem_status_changed frame, got: {plat_only_text}"
    );
    assert!(
        plat_only_text.contains("Operator window internal note for ci maintenance"),
        "platform status-only caller should receive unredacted summary, got: {plat_only_text}"
    );
    assert!(
        !plat_only_text.contains("problem_opened") && !plat_only_text.contains("log_entry"),
        "platform status-only stream leaked obs:problems/logs events: {plat_only_text}"
    );
}

#[tokio::test]
async fn test_mcp_server_router_with_ingress_serves_mcp_and_console_without_overlap() {
    let _guard = ENV_LOCK.lock().await;
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let ingress = IngressEngine::new(store.clone(), "node-a".to_string());
    let app = mu_observable_hub::mcp::McpServer::new(store).router_with_ingress(ingress);

    for path in [
        "/mcp/sse",
        "/api/obs/v1/status/subsystems",
        "/api/v1/ingress/overview",
        "/api/obs/v1/events",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("GET endpoint");
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
    }
}

#[tokio::test]
async fn test_subsystems_http_reflects_active_runtime_problem_and_scopes_platform() {
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ts = 1_700_000_500_000_000_000i64;
    seed_problem_span(&store, "trace-reg-fail", "mu-registry", now_ts);

    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    // Healthy upstream probe must not mask an active runtime SLO/causal degradation
    ingress.add_route(
        "r-mu-registry",
        "/reg",
        "https://192.0.2.10:8443",
        "mu-registry",
        true,
        false,
    );

    let verifier = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-rt",
    )));
    verifier.bind_principal("rt-viewer", 1, &["viewer"], RoleLeases::default());
    verifier.bind_principal(
        "rt-admin",
        1,
        &["viewer", "platform-admin"],
        RoleLeases::default(),
    );
    verifier
        .activate_timed_role("rt-admin", "platform-admin", true, epoch_ms_now())
        .expect("timed lease activated");
    let auth: Arc<dyn ObsAuthVerifier> = verifier;
    let router = build_console_api_router_with_auth(store, ingress, auth);

    // 1. Authenticated caller sees `repository` degraded with PROB-CAUSAL-mu-registry-mu-registry,
    // while `observability` and `platform` remain `live` (degraded_or_offline_count == 1).
    let auth_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .header(HEADER_PROXY_SECRET, "edge-secret-rt")
                .header(HEADER_FORWARDED_USER, "rt-viewer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_snap: SubsystemsStatusResponse =
        serde_json::from_slice(&auth_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(auth_snap.overall_state, SubsystemHealthState::Degraded);
    assert_eq!(auth_snap.degraded_or_offline_count, 1);

    let repo_auth = auth_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Repository)
        .unwrap();
    assert_eq!(repo_auth.state, SubsystemHealthState::Degraded);
    assert_eq!(repo_auth.mode, SubsystemOverrideMode::Auto);
    assert_eq!(repo_auth.upstream_health.as_deref(), Some("HEALTHY"));
    assert!(
        repo_auth
            .summary
            .contains("PROB-CAUSAL-mu-registry-mu-registry"),
        "unexpected summary: {}",
        repo_auth.summary
    );

    let obs_auth = auth_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Observability)
        .unwrap();
    assert_eq!(obs_auth.state, SubsystemHealthState::Live);

    let plat_auth = auth_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Platform)
        .unwrap();
    assert_eq!(plat_auth.state, SubsystemHealthState::Live);

    // 2. Anonymous-redacted caller sees `repository` degraded with generic redacted summary,
    // `observability` and `platform` live, overall_state == "degraded", degraded_or_offline_count == 1.
    let anon_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_resp.status(), StatusCode::OK);
    let anon_snap: SubsystemsStatusResponse =
        serde_json::from_slice(&anon_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(anon_snap.overall_state, SubsystemHealthState::Degraded);
    assert_eq!(anon_snap.degraded_or_offline_count, 1);

    let repo_anon = anon_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Repository)
        .unwrap();
    assert_eq!(repo_anon.state, SubsystemHealthState::Degraded);
    assert_eq!(repo_anon.summary, "Degraded operation");
    assert_eq!(repo_anon.upstream_health, None);
    assert_eq!(repo_anon.updated_by, None);

    let obs_anon = anon_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Observability)
        .unwrap();
    assert_eq!(obs_anon.state, SubsystemHealthState::Live);
    assert_eq!(obs_anon.summary, "Operational");

    let plat_anon = anon_snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Platform)
        .unwrap();
    assert_eq!(plat_anon.state, SubsystemHealthState::Live);
    assert_eq!(plat_anon.summary, "Operational");

    // 3. Maintenance override suppresses the runtime problem, and clearing back to auto restores Degraded.
    let maint_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/obs/v1/status/subsystems/repository/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-rt")
                .header(HEADER_FORWARDED_USER, "rt-admin")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "state": "in-maintenance" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(maint_put.status(), StatusCode::OK);

    let maint_get = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let maint_snap: SubsystemsStatusResponse =
        serde_json::from_slice(&maint_get.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        maint_snap.overall_state,
        SubsystemHealthState::InMaintenance
    );
    assert_eq!(maint_snap.degraded_or_offline_count, 0);

    let maint_del = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/obs/v1/status/subsystems/repository/maintenance")
                .header(HEADER_PROXY_SECRET, "edge-secret-rt")
                .header(HEADER_FORWARDED_USER, "rt-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(maint_del.status(), StatusCode::OK);
    let restored_dto: SubsystemStatusDto =
        serde_json::from_slice(&maint_del.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(restored_dto.state, SubsystemHealthState::Degraded);
    assert_eq!(restored_dto.mode, SubsystemOverrideMode::Auto);
}

#[tokio::test]
async fn test_logs_http_redaction_gated_by_obs_unredacted_read() {
    use mu_auth::SUPER_OPERATOR_ROLE_ID;
    use mu_observable_hub::LogsQueryResponse;
    use mu_observable_ipc::OtelLogEntry;

    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ns = 1_700_000_500_000_000_000i64;
    store
        .insert_logs(&[
            OtelLogEntry {
                timestamp_unix_nano: now_ns,
                trace_id: "trace-unredacted-1".into(),
                span_id: "span-unredacted-1".into(),
                severity_number: 17,
                severity_text: "ERROR".into(),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-riscv64.corp.internal".into(),
                body: "cargo compile error at /Users/builder/workspace/src/lib.rs:99 connecting to https://10.20.30.40:8443/crates/new Authorization: Bearer secret-bearer-val token=ghp_secretpat999".into(),
                attributes_json: r#"{"manifest_path":"/var/lib/mu-ci/work/Cargo.toml","api_key":"secret-attr-key"}"#.into(),
                job_id: Some("job-unredacted-1".into()),
                stage_id: Some("build".into()),
            },
        ])
        .expect("insert log");

    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    let verifier = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-logs",
    )));
    verifier.bind_principal("base-viewer", 1, &["viewer"], RoleLeases::default());
    verifier.bind_principal(
        "super-op",
        1,
        &["viewer", SUPER_OPERATOR_ROLE_ID],
        RoleLeases::default(),
    );
    verifier
        .activate_timed_role("super-op", SUPER_OPERATOR_ROLE_ID, true, epoch_ms_now())
        .expect("super-operator activated");

    let auth: Arc<dyn ObsAuthVerifier> = verifier;
    let router = build_console_api_router_with_auth(store, ingress, auth);

    // 1. Anonymous caller fails closed (401) on /api/obs/v1/logs
    let anon_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/logs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Baseline authenticated viewer sees <path-redacted>, masked IP, short hostname, and scrubbed secrets
    for uri in ["/api/obs/v1/logs", "/api/obs/v1/logs?q=cargo"] {
        let viewer_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(HEADER_PROXY_SECRET, "edge-secret-logs")
                    .header(HEADER_FORWARDED_USER, "base-viewer")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(viewer_resp.status(), StatusCode::OK);
        let parsed: LogsQueryResponse =
            serde_json::from_slice(&viewer_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(parsed.logs.len(), 1);
        let item = &parsed.logs[0];
        assert!(item.body.contains("<path-redacted>"));
        assert!(!item.body.contains("/Users/builder/workspace/src/lib.rs"));
        assert!(!item.body.contains("10.20.30.40"));
        assert!(!item.body.contains("secret-bearer-val"));
        assert!(!item.body.contains("ghp_secretpat999"));
        assert_eq!(item.node_id, "worker-riscv64");
        assert_eq!(item.attributes["manifest_path"], json!("<path-redacted>"));
        assert_eq!(item.attributes["api_key"], json!("[REDACTED]"));
    }

    // Baseline viewer on /api/v1/jobs/{job_id}/log also receives <path-redacted>
    let viewer_job = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/jobs/job-unredacted-1/log")
                .header(HEADER_PROXY_SECRET, "edge-secret-logs")
                .header(HEADER_FORWARDED_USER, "base-viewer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_job.status(), StatusCode::OK);
    let viewer_job_text = String::from_utf8(
        viewer_job
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(viewer_job_text.contains("<path-redacted>"));
    assert!(!viewer_job_text.contains("/Users/builder/workspace/src/lib.rs"));

    // 3. Privileged super-operator (`obs:unredacted.read`) sees raw Cargo/compiler paths, URIs, and IPs,
    // while credentials/secrets remain unconditionally scrubbed
    for uri in ["/api/obs/v1/logs", "/api/obs/v1/logs?q=cargo"] {
        let super_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(HEADER_PROXY_SECRET, "edge-secret-logs")
                    .header(HEADER_FORWARDED_USER, "super-op")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(super_resp.status(), StatusCode::OK);
        let parsed: LogsQueryResponse =
            serde_json::from_slice(&super_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(parsed.logs.len(), 1);
        let item = &parsed.logs[0];
        assert!(item.body.contains("/Users/builder/workspace/src/lib.rs:99"));
        assert!(item.body.contains("https://10.20.30.40:8443/crates/new"));
        assert!(!item.body.contains("<path-redacted>"));
        assert!(!item.body.contains("secret-bearer-val"));
        assert!(!item.body.contains("ghp_secretpat999"));
        assert!(item.body.contains("[REDACTED]"));
        assert!(item.body.contains("token=[REDACTED]"));
        assert_eq!(item.node_id, "worker-riscv64.corp.internal");
        assert_eq!(
            item.attributes["manifest_path"],
            json!("/var/lib/mu-ci/work/Cargo.toml")
        );
        assert_eq!(item.attributes["api_key"], json!("[REDACTED]"));
    }

    let super_job = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/jobs/job-unredacted-1/log")
                .header(HEADER_PROXY_SECRET, "edge-secret-logs")
                .header(HEADER_FORWARDED_USER, "super-op")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(super_job.status(), StatusCode::OK);
    let super_job_text = String::from_utf8(
        super_job
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(super_job_text.contains("/Users/builder/workspace/src/lib.rs:99"));
    assert!(!super_job_text.contains("secret-bearer-val"));
    assert!(!super_job_text.contains("ghp_secretpat999"));
}

#[tokio::test]
async fn test_high_cardinality_v_metrics_heartbeat_and_subsystems_under_500ms() {
    use mu_observable_hub::evaluate_deterministic_problems;
    use mu_observable_ipc::OtelMetricEntry;
    use std::time::Instant;

    let _guard = ENV_LOCK.lock().await;
    let store = HotDuckDbStore::open_in_memory().expect("open store");
    let now_ns = 1_795_000_000_000_000_000i64;
    let stale_ns = now_ns - 600_000_000_000;

    // Seed 30,000 synthetic v_metrics rows with unique attributes_json values across
    // healthy canonical hosts (node-a, node-b), a stale host (node-stale), and a
    // ci_stage_child-only host (node-child-only) that must remain excluded.
    let total_rows = 30_000usize;
    let mut batch = Vec::with_capacity(5_000);
    for i in 0..total_rows {
        let (node_id, svc_name, metric_name, ts_ns, attrs) = match i % 100 {
            0 => (
                "node-stale",
                "musentinel",
                "host.cpu.utilization",
                stale_ns,
                format!(r#"{{"sample_id":{i},"cluster":"x100","tag":"stale-{i}"}}"#),
            ),
            1 => (
                "node-child-only",
                "musentinel",
                "host.cpu.utilization",
                stale_ns,
                format!(r#"{{"execution_context":"ci_stage_child","sample_id":{i}}}"#),
            ),
            2..=50 => (
                "node-a",
                "musentinel",
                "host.cpu.utilization",
                if i < total_rows - 200 {
                    stale_ns
                } else {
                    now_ns - 5_000_000_000
                },
                format!(r#"{{"sample_id":{i},"core":{},"tag":"a-{i}"}}"#, i % 8),
            ),
            _ => (
                "node-b",
                "app-telemetry",
                "host.memory.used_bytes",
                if i < total_rows - 200 {
                    stale_ns
                } else {
                    now_ns - 10_000_000_000
                },
                format!(r#"{{"sample_id":{i},"core":{},"tag":"b-{i}"}}"#, i % 8),
            ),
        };
        batch.push(OtelMetricEntry {
            timestamp_unix_nano: ts_ns,
            service_name: svc_name.into(),
            node_id: node_id.into(),
            metric_name: metric_name.into(),
            metric_unit: "pct".into(),
            value_f64: (i % 100) as f64,
            arch: "x86_64".into(),
            cpu_cluster: None,
            vlen_bits: None,
            memlock_used_bytes: None,
            memlock_limit_bytes: None,
            trace_id: None,
            span_id: None,
            attributes_json: attrs,
        });
        if batch.len() == 5_000 {
            store
                .insert_metrics_batch(&batch)
                .expect("insert metric batch");
            batch.clear();
        }
    }
    if !batch.is_empty() {
        store
            .insert_metrics_batch(&batch)
            .expect("insert trailing metric batch");
    }

    let t_det = Instant::now();
    let det = evaluate_deterministic_problems(&store, 3600, Some(now_ns))
        .expect("evaluate deterministic problems");
    let det_elapsed = t_det.elapsed();
    assert!(
        det_elapsed < Duration::from_millis(500),
        "evaluate_deterministic_problems took {det_elapsed:?} (> 500ms) across {total_rows} v_metrics rows"
    );

    assert!(
        det.problems
            .iter()
            .any(|p| p.problem_id == "PROB-HEARTBEAT-node-stale"
                && p.category == "heartbeat_staleness"),
        "expected PROB-HEARTBEAT-node-stale in {:?}",
        det.problems
    );
    for excluded_or_healthy in ["node-a", "node-b", "node-child-only"] {
        let pid = format!("PROB-HEARTBEAT-{excluded_or_healthy}");
        assert!(
            !det.problems.iter().any(|p| p.problem_id == pid),
            "unexpected heartbeat staleness problem {pid}"
        );
    }

    let ingress = IngressEngine::new(store.clone(), "node-a".into());
    let auth: Arc<dyn ObsAuthVerifier> = Arc::new(MuAuthFolioVerifier::public_status_only(Some(
        "edge-secret-perf",
    )));
    let router = build_console_api_router_with_auth(store.clone(), ingress, auth);

    let t_http = Instant::now();
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let http_elapsed = t_http.elapsed();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        http_elapsed < Duration::from_millis(500),
        "GET /api/obs/v1/status/subsystems took {http_elapsed:?} (> 500ms)"
    );
    let snap: SubsystemsStatusResponse =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let plat = snap
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Platform)
        .expect("platform subsystem present");
    assert_eq!(plat.state, SubsystemHealthState::Degraded);

    // Telemetry ingest bumps write_seq without invalidating the 2s problem-cards TTL cache;
    // exclusions_seq invalidation clears the cache immediately and restores Platform -> Live.
    let seq_before = store.write_seq();
    let excl_seq_before = store.exclusions_seq();
    store
        .insert_metrics_batch(&[OtelMetricEntry {
            timestamp_unix_nano: now_ns,
            service_name: "musentinel".into(),
            node_id: "node-stale".into(),
            metric_name: "host.cpu.utilization".into(),
            metric_unit: "pct".into(),
            value_f64: 12.0,
            arch: "x86_64".into(),
            cpu_cluster: None,
            vlen_bits: None,
            memlock_used_bytes: None,
            memlock_limit_bytes: None,
            trace_id: None,
            span_id: None,
            attributes_json: r#"{"sample_id":"recovery"}"#.into(),
        }])
        .expect("insert recovery metric");
    assert!(store.write_seq() > seq_before);
    assert_eq!(store.exclusions_seq(), excl_seq_before);

    store.invalidate_problem_cards_cache();
    assert!(store.exclusions_seq() > excl_seq_before);

    let resp_after = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/obs/v1/status/subsystems")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_after.status(), StatusCode::OK);
    let snap_after: SubsystemsStatusResponse =
        serde_json::from_slice(&resp_after.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let plat_after = snap_after
        .subsystems
        .iter()
        .find(|s| s.id == PlatformSubsystemId::Platform)
        .expect("platform subsystem present");
    assert_eq!(plat_after.state, SubsystemHealthState::Live);
}
