use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post, put},
    Json, Router,
};
use duckdb::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::analytics::exclusions::{MonitoringExclusions, MonitoringExclusionsUpdateRequest};
use crate::analytics::purepath::{
    compute_purepath_waterfall, list_trace_summaries, TraceListFilter, TraceListQuery,
};
use crate::analytics::smartscape::{compute_smartscape_topology, DEFAULT_SMARTSCAPE_WINDOW_SECS};
use crate::error::MuObserveError;
use crate::ingress::{IngressEngine, UpstreamHealthChecker};
use crate::server::auth::{
    authorize_http_any_read, authorize_http_request, AuthContext, MuAuthFolioVerifier,
    ObsAuthVerifier, ObsPermission,
};
use crate::server::sanitize::PrivacyRedactor;
use crate::server::subsystem_status::{
    apply_maintenance_policy_to_causal_cards, collect_merged_problem_cards,
    CausalMaintenanceFilterOutcome, MaintenanceCommand, PlatformSubsystemId,
    SubsystemMaintenanceRequest, SubsystemStatusChangedEvent, SubsystemStatusRegistry,
};
use crate::storage::hot_duckdb::{
    append_log_cursor_clause, build_log_token_search_clause, format_log_cursor, map_v_logs_row,
    parse_log_cursor, push_cursor_params, tokenize_query_text, HotDuckDbStore, LogPageCursor,
};
use crate::DEFAULT_HOT_RETENTION_DAYS;

/// Shared Axum router state backing observability, ingress, subsystem status, and authorization gates.
#[derive(Clone)]
pub struct ConsoleApiState {
    pub store: HotDuckDbStore,
    pub ingress: Arc<IngressEngine>,
    pub subsystems: Arc<SubsystemStatusRegistry>,
    pub auth: Arc<dyn ObsAuthVerifier>,
}

impl axum::extract::FromRef<ConsoleApiState> for HotDuckDbStore {
    fn from_ref(state: &ConsoleApiState) -> Self {
        state.store.clone()
    }
}

impl axum::extract::FromRef<ConsoleApiState> for Arc<IngressEngine> {
    fn from_ref(state: &ConsoleApiState) -> Self {
        state.ingress.clone()
    }
}

impl axum::extract::FromRef<ConsoleApiState> for Arc<SubsystemStatusRegistry> {
    fn from_ref(state: &ConsoleApiState) -> Self {
        state.subsystems.clone()
    }
}

impl axum::extract::FromRef<ConsoleApiState> for Arc<dyn ObsAuthVerifier> {
    fn from_ref(state: &ConsoleApiState) -> Self {
        Arc::clone(&state.auth)
    }
}

/// Sanitized log row returned by `GET /api/v1/logs` (`M6.4`, `#44`–`#45`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsoleLogItem {
    pub timestamp_unix_nano: i64,
    pub timestamp_ms: i64,
    pub trace_id: String,
    pub span_id: String,
    pub severity_number: i32,
    pub severity_text: String,
    pub service: String,
    pub service_name: String,
    pub node_id: String,
    pub body: String,
    pub attributes: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    #[serde(default)]
    pub line_no: u32,
    #[serde(default)]
    pub stream: u8,
    #[serde(default)]
    pub dedup_hash: u64,
}

/// Alias for [`ConsoleLogItem`] used by token search and line-indexed log queries.
pub type SanitizedLogRecord = ConsoleLogItem;

/// Paginated response for `GET /api/v1/logs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogsQueryResponse {
    pub severity: String,
    pub total: usize,
    pub logs: Vec<ConsoleLogItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_matched: Option<u64>,
}

/// Single metric timeseries sample with optional W3C exemplar linkage (`M6.4`, `#44`, `#46`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricTimeseriesPoint {
    pub timestamp_unix_nano: i64,
    pub timestamp_ms: i64,
    pub service: String,
    pub service_name: String,
    pub node_id: String,
    pub metric_name: String,
    pub metric_unit: String,
    pub value_f64: f64,
    pub arch: String,
    pub cpu_cluster: Option<String>,
    pub vlen_bits: Option<u32>,
    pub memlock_used_bytes: Option<u64>,
    pub memlock_limit_bytes: Option<u64>,
    pub exemplar_trace_id: Option<String>,
    pub exemplar_span_id: Option<String>,
    pub attributes: Value,
}

/// Hardware cluster efficiency comparison row (`X100` vs `A100` vs `x86_64`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClusterEfficiencyItem {
    pub arch: String,
    pub cpu_cluster: String,
    pub vlen_bits: u32,
    pub run_count: u64,
    pub avg_ns_per_iter: f64,
    pub min_ns_per_iter: f64,
    pub max_ns_per_iter: f64,
}

/// Response payload for `GET /api/v1/metrics/timeseries` and `GET /api/observe/metrics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsTimeseriesResponse {
    pub metric: String,
    pub window: String,
    pub window_secs: u64,
    pub total: usize,
    pub series: Vec<MetricTimeseriesPoint>,
    pub cluster_efficiency: Vec<ClusterEfficiencyItem>,
}

/// Sanitized hybrid DuckDB + cold Zstd Parquet storage health summary (`M6.4`, `#47`–`#49`).
/// Strictly omits any host filesystem paths or raw SQL queries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreStatusResponse {
    pub total_spans: u64,
    pub total_logs: u64,
    pub total_metric_points: u64,
    pub total_test_runs: u64,
    pub total_benchmark_runs: u64,
    pub hot_spans: u64,
    pub hot_logs: u64,
    pub hot_metric_points: u64,
    pub cold_spans: u64,
    pub cold_logs: u64,
    pub cold_metric_points: u64,
    pub parquet_segments: u64,
    pub storage_bytes: u64,
    pub hot_duckdb_bytes: u64,
    pub cold_parquet_bytes: u64,
    pub compression_codec: String,
    pub estimated_compression_ratio: f64,
    pub retention_days: u32,
    pub cold_ttl_days: u32,
    pub healthy: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SmartscapeQueryParams {
    window_secs: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TraceListQueryParams {
    filter: Option<String>,
    service: Option<String>,
    status: Option<String>,
    job_id: Option<String>,
    digest: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LogsQueryParams {
    severity: Option<String>,
    service: Option<String>,
    trace_id: Option<String>,
    job_id: Option<String>,
    token: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    from: Option<i64>,
    to: Option<i64>,
    before: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MetricsQueryParams {
    metric: Option<String>,
    window: Option<String>,
    cluster: Option<String>,
    limit: Option<usize>,
}

/// Builds the read-only observability Axum [`Router`] mounting `/api/v1/*`, `/api/v1/console/*`,
/// `/api/observe/*`, and `/api/*` endpoints with `Cache-Control: no-store`.
pub fn build_console_api_router(store: HotDuckDbStore) -> Router {
    let node_id = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_NODE_ID",
        "MU_OBSERVABLE_NODE_ID",
        "MUOBSERVE_NODE_ID",
    ])
    .unwrap_or_else(|| "node-a".to_string());
    let ingress = IngressEngine::new(store.clone(), node_id);
    UpstreamHealthChecker::spawn(ingress.clone(), Duration::from_secs(10));
    build_console_api_router_with_ingress(store, ingress)
}

/// Builds the console observability and control-plane router with default environment auth policy.
pub fn build_console_api_router_with_ingress(
    store: HotDuckDbStore,
    ingress: Arc<IngressEngine>,
) -> Router {
    let auth: Arc<dyn ObsAuthVerifier> = Arc::new(MuAuthFolioVerifier::from_env());
    build_console_api_router_with_auth(store, ingress, auth)
}

/// Builds the console router with explicit `ingress` engine and [`ObsAuthVerifier`] policy implementation.
pub fn build_console_api_router_with_auth(
    store: HotDuckDbStore,
    ingress: Arc<IngressEngine>,
    auth: Arc<dyn ObsAuthVerifier>,
) -> Router {
    let subsystems = SubsystemStatusRegistry::new(store.clone());
    if tokio::runtime::Handle::try_current().is_ok() {
        subsystems.spawn_expiry_reaper(Duration::from_secs(5));
    }
    build_console_api_router_with_state(ConsoleApiState {
        store,
        ingress,
        subsystems,
        auth,
    })
}

/// Mounts a route on both `path` and its trailing-slash variant (`{path}/`) so native handlers
/// resolve cleanly without entering `handle_ingress_fallback`.
fn mount_console_route(
    router: Router<ConsoleApiState>,
    path: &str,
    method_router: axum::routing::MethodRouter<ConsoleApiState>,
) -> Router<ConsoleApiState> {
    let router = router.route(path, method_router.clone());
    if path.len() > 1 && !path.ends_with('/') {
        router.route(&format!("{path}/"), method_router)
    } else {
        router
    }
}

fn mount_console_routes(
    mut router: Router<ConsoleApiState>,
    paths: &[&str],
    method_router: axum::routing::MethodRouter<ConsoleApiState>,
) -> Router<ConsoleApiState> {
    for path in paths {
        router = mount_console_route(router, path, method_router.clone());
    }
    router
}

/// Builds the console router directly from a preconstructed [`ConsoleApiState`].
pub fn build_console_api_router_with_state(state: ConsoleApiState) -> Router {
    let mut router = Router::new();
    router = mount_console_routes(router, &["/health", "/healthz"], get(handle_get_health));
    // Smartscape topology
    router = mount_console_routes(
        router,
        &[
            "/api/v1/smartscape",
            "/api/v1/console/smartscape",
            "/api/observe/smartscape",
            "/api/smartscape",
            "/api/obs/v1/smartscape",
        ],
        get(handle_get_smartscape),
    );
    // Deterministic SLO problems & SSE feed
    router = mount_console_routes(
        router,
        &[
            "/api/v1/problems",
            "/api/v1/console/problems",
            "/api/observe/problems",
            "/api/problems",
            "/api/obs/v1/problems",
        ],
        get(handle_get_problems),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/events",
            "/api/observe/events",
            "/api/events",
            "/api/obs/v1/events",
        ],
        get(handle_get_problem_events_sse),
    );
    // PurePath traces list & waterfall
    router = mount_console_routes(
        router,
        &[
            "/api/v1/traces",
            "/api/v1/console/traces",
            "/api/observe/traces",
            "/api/traces",
            "/api/obs/v1/traces",
        ],
        get(handle_get_traces),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/traces/{trace_id}",
            "/api/v1/traces/{trace_id}/purepath",
            "/api/v1/console/traces/{trace_id}",
            "/api/v1/console/traces/{trace_id}/purepath",
            "/api/observe/traces/{trace_id}",
            "/api/observe/traces/{trace_id}/purepath",
            "/api/traces/{trace_id}",
            "/api/traces/{trace_id}/purepath",
            "/api/obs/v1/traces/{trace_id}",
            "/api/obs/v1/traces/{trace_id}/purepath",
        ],
        get(handle_get_trace_purepath),
    );
    // Fixed-filter structured logs, facets & CI job log stream
    router = mount_console_routes(
        router,
        &[
            "/api/v1/logs",
            "/api/v1/console/logs",
            "/api/observe/logs",
            "/api/logs",
            "/api/obs/v1/logs",
        ],
        get(handle_get_logs),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/logs/facets",
            "/api/obs/v1/logs/facets",
            "/api/observe/logs/facets",
            "/api/logs/facets",
            "/api/v1/logs/aggregations",
            "/api/obs/v1/logs/aggregations",
        ],
        get(handle_get_log_facets),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/jobs/{job_id}/log",
            "/api/v1/jobs/{job_id}/logs",
            "/api/v1/console/jobs/{job_id}/log",
            "/api/v1/console/jobs/{job_id}/logs",
            "/api/observe/jobs/{job_id}/log",
            "/api/observe/jobs/{job_id}/logs",
            "/api/jobs/{job_id}/log",
            "/api/jobs/{job_id}/logs",
            "/api/obs/v1/jobs/{job_id}/log",
            "/api/obs/v1/jobs/{job_id}/logs",
        ],
        get(handle_get_job_log),
    );
    // Fixed-filter metrics timeseries & cluster efficiency
    router = mount_console_routes(
        router,
        &[
            "/api/v1/metrics/timeseries",
            "/api/v1/metrics",
            "/api/v1/console/metrics",
            "/api/v1/console/metrics/timeseries",
            "/api/observe/metrics",
            "/api/metrics",
            "/api/metrics/timeseries",
            "/api/obs/v1/metrics",
            "/api/obs/v1/metrics/timeseries",
        ],
        get(handle_get_metrics),
    );
    // Sanitized storage health status
    router = mount_console_routes(
        router,
        &[
            "/api/v1/store/status",
            "/api/v1/datastore",
            "/api/v1/console/store/status",
            "/api/v1/console/datastore",
            "/api/observe/datastore",
            "/api/observe/store/status",
            "/api/store/status",
            "/api/datastore",
            "/api/obs/v1/store/status",
            "/api/obs/v1/datastore",
        ],
        get(handle_get_store_status),
    );
    // Ingress reverse proxy routes, upstreams, overview & dynamic configuration
    router = mount_console_routes(
        router,
        &[
            "/api/v1/ingress/routes",
            "/api/observe/ingress/routes",
            "/api/ingress/routes",
            "/api/obs/v1/ingress/routes",
        ],
        get(handle_get_ingress_routes).post(handle_post_ingress_route),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/ingress/tls",
            "/api/observe/ingress/tls",
            "/api/ingress/tls",
            "/api/obs/v1/ingress/tls",
        ],
        post(handle_post_ingress_tls),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/ingress/upstreams",
            "/api/observe/ingress/upstreams",
            "/api/ingress/upstreams",
            "/api/obs/v1/ingress/upstreams",
        ],
        get(handle_get_ingress_upstreams),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/ingress/overview",
            "/api/observe/ingress/overview",
            "/api/ingress/overview",
            "/api/obs/v1/ingress/overview",
        ],
        get(handle_get_ingress_overview),
    );
    // Unified 7-subsystem operational status & maintenance override controls
    router = mount_console_routes(
        router,
        &[
            "/api/v1/status/subsystems",
            "/api/v1/console/status/subsystems",
            "/api/observe/status/subsystems",
            "/api/status/subsystems",
            "/api/obs/v1/status/subsystems",
        ],
        get(handle_get_subsystems),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/status/subsystems/{id}/maintenance",
            "/api/v1/console/status/subsystems/{id}/maintenance",
            "/api/observe/status/subsystems/{id}/maintenance",
            "/api/status/subsystems/{id}/maintenance",
            "/api/obs/v1/status/subsystems/{id}/maintenance",
        ],
        put(handle_put_subsystem_maintenance).delete(handle_delete_subsystem_maintenance),
    );
    router = mount_console_routes(
        router,
        &[
            "/api/v1/status/exclusions",
            "/api/v1/console/status/exclusions",
            "/api/observe/status/exclusions",
            "/api/status/exclusions",
            "/api/obs/v1/status/exclusions",
        ],
        get(handle_get_monitoring_exclusions).put(handle_put_monitoring_exclusions),
    );
    router = mount_console_routes(
        router,
        &["/api/v1/admin/compact"],
        post(handle_post_admin_compact).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)),
    );

    router.fallback(handle_ingress_fallback).with_state(state)
}

async fn handle_get_health(State(store): State<HotDuckDbStore>) -> Response {
    match store.count_rows("otel_logs") {
        Ok(total_logs) => no_store_json(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "service": "mu-observable-hub",
                "healthy": true,
                "total_logs": total_logs
            }),
        ),
        Err(e) => json_error_response(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AdminCompactRequest {
    hot_retention_days: Option<u32>,
    raw_telemetry_ttl_days: Option<u32>,
    max_store_bytes: Option<u64>,
    min_free_disk_bytes: Option<u64>,
}

async fn handle_post_admin_compact(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let auth_ctx =
        match authorize_request_async(&auth, &headers, ObsPermission::PlatformMaintenanceWrite)
            .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return *resp,
        };

    let req: AdminCompactRequest = if body.iter().all(u8::is_ascii_whitespace) {
        AdminCompactRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => return json_error_response(StatusCode::BAD_REQUEST, &err.to_string()),
        }
    };
    let Some(parquet_root) = store
        .parquet_root()
        .map(Path::to_path_buf)
        .or_else(|| crate::config::resolve_parquet_root(None, store.db_path(), false))
    else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "Compaction requires a configured parquet_root directory",
        );
    };

    let mut cfg = crate::config::resolve_compactor_config_from_env(parquet_root);
    if let Some(days) = req.hot_retention_days {
        cfg = cfg.with_hot_retention_days(days);
    }
    if let Some(ttl_days) = req.raw_telemetry_ttl_days {
        cfg = cfg.with_raw_telemetry_ttl_days(ttl_days.clamp(30, 90));
    }
    if let Some(max_bytes) = req.max_store_bytes {
        cfg = cfg.with_max_store_bytes(max_bytes);
    }
    if let Some(min_free) = req.min_free_disk_bytes {
        cfg = cfg.with_min_free_disk_bytes(min_free);
    }

    let now_ns = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_else(|| {
        chrono::Utc::now()
            .timestamp_millis()
            .saturating_mul(1_000_000)
    });

    let redactor = PrivacyRedactor::for_unredacted_read(auth_ctx.has_unredacted_read());
    match tokio::task::spawn_blocking(move || {
        crate::storage::ParquetCompactor::new(cfg).compact_at_now(&store, now_ns)
    })
    .await
    {
        Ok(Ok(mut report)) => {
            for path in &mut report.parquet_files_written {
                *path = std::path::PathBuf::from(redactor.redact_str(&path.to_string_lossy()));
            }
            no_store_json(StatusCode::OK, &report)
        }
        Ok(Err(e)) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        Err(e) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Admin compaction task failed: {e}"),
        ),
    }
}

async fn authorize_request_async(
    auth: &Arc<dyn ObsAuthVerifier>,
    headers: &HeaderMap,
    permission: ObsPermission,
) -> Result<AuthContext, Box<Response>> {
    let auth_clone = Arc::clone(auth);
    let headers_clone = headers.clone();
    tokio::task::spawn_blocking(move || {
        authorize_http_request(&*auth_clone, &headers_clone, permission)
    })
    .await
    .map_err(|e| {
        Box::new(json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &e.to_string(),
        ))
    })?
}

async fn authorize_any_read_async(
    auth: &Arc<dyn ObsAuthVerifier>,
    headers: &HeaderMap,
    permissions: &'static [ObsPermission],
) -> Result<AuthContext, Box<Response>> {
    let auth_clone = Arc::clone(auth);
    let headers_clone = headers.clone();
    tokio::task::spawn_blocking(move || {
        authorize_http_any_read(&*auth_clone, &headers_clone, permissions)
    })
    .await
    .map_err(|e| {
        Box::new(json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &e.to_string(),
        ))
    })?
}

async fn handle_get_smartscape(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    q_res: Result<Query<SmartscapeQueryParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::SmartscapeRead).await
    {
        return *resp;
    }
    let Query(params) = match q_res {
        Ok(q) => q,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let window_secs = match params.window_secs {
        Some(0) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "window_secs must be between 1 and 604800",
            )
        }
        Some(w) if w > 604_800 => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "window_secs must not exceed 604800 (7 days)",
            )
        }
        Some(w) => w,
        None => DEFAULT_SMARTSCAPE_WINDOW_SECS,
    };

    let store_clone = store.clone();
    match tokio::task::spawn_blocking(move || {
        compute_smartscape_topology(&store_clone, window_secs, None)
    })
    .await
    {
        Ok(Ok(topo)) => no_store_json(StatusCode::OK, &topo),
        Ok(Err(e)) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        Err(e) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Smartscape task failed: {e}"),
        ),
    }
}

async fn collect_causal_problem_cards(
    store: &HotDuckDbStore,
    subsystems: &SubsystemStatusRegistry,
    window_secs: u64,
) -> Result<CausalMaintenanceFilterOutcome, MuObserveError> {
    let store_clone = store.clone();
    let mut all_problems = tokio::task::spawn_blocking(move || {
        collect_merged_problem_cards(&store_clone, window_secs, true)
    })
    .await
    .map_err(|e| {
        MuObserveError::Io(std::io::Error::other(format!(
            "Problem query task failed: {e}"
        )))
    })??;

    // Asynchronously synthesize AI diagnosis across all problems concurrently
    let synthesis_futures = all_problems.iter().map(|p| {
        crate::analytics::causal::synthesize_ai_diagnosis(
            &p.impacted_entity,
            &p.root_cause_service,
            &p.causal_chain,
            p.root_cause_error_message.as_deref(),
            &p.slo_metric,
            p.confidence_score,
        )
    });
    let diagnoses = futures_util::future::join_all(synthesis_futures).await;
    for (p, ai) in all_problems.iter_mut().zip(diagnoses) {
        p.ai_diagnosis = Some(ai);
    }

    let active_maintenance = subsystems.active_maintenance_windows(None);
    Ok(apply_maintenance_policy_to_causal_cards(
        all_problems,
        &active_maintenance,
    ))
}

async fn handle_get_problems(
    State(store): State<HotDuckDbStore>,
    State(subsystems): State<Arc<SubsystemStatusRegistry>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    q_res: Result<Query<SmartscapeQueryParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::ProblemsRead).await {
        return *resp;
    }
    let Query(params) = match q_res {
        Ok(q) => q,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let window_secs = match params.window_secs {
        Some(0) | Some(604_801..) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "window_secs must be between 1 and 604800",
            )
        }
        Some(w) => w,
        None => DEFAULT_SMARTSCAPE_WINDOW_SECS,
    };

    let outcome = match collect_causal_problem_cards(&store, &subsystems, window_secs).await {
        Ok(p) => p,
        Err(e) => return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let open_count = outcome.active_problems.len();
    let resp = crate::analytics::causal::CausalProblemsFeedResponse {
        window_secs,
        open_count,
        total: open_count,
        suppressed_count: outcome.suppressed_problems.len(),
        active_maintenance_subsystems: outcome.active_maintenance_subsystems,
        suppressed_problems: outcome.suppressed_problems,
        problems: outcome.active_problems,
    };

    no_store_json(StatusCode::OK, &resp)
}

struct ObsEventsStreamState {
    store: HotDuckDbStore,
    subsystems: Arc<SubsystemStatusRegistry>,
    rx: tokio::sync::broadcast::Receiver<String>,
    ticker: tokio::time::Interval,
    pending_events: VecDeque<(&'static str, String)>,
    known_problems: BTreeMap<String, crate::analytics::causal::CausalProblemCard>,
}

fn parse_broadcast_problem_event(
    msg: &str,
) -> (
    bool,
    Option<String>,
    Option<crate::analytics::causal::CausalProblemCard>,
) {
    let val = serde_json::from_str::<Value>(msg).ok();
    let pid = val
        .as_ref()
        .and_then(|v| v.get("problem_id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let resolved = val
        .as_ref()
        .and_then(|v| v.get("status"))
        .and_then(Value::as_str)
        .is_some_and(|s| {
            matches!(
                s.trim().to_ascii_uppercase().as_str(),
                "RESOLVED" | "CLOSED"
            )
        });
    let card = if resolved {
        None
    } else {
        serde_json::from_str::<crate::analytics::causal::CausalProblemCard>(msg).ok()
    };
    (resolved, pid, card)
}

async fn handle_get_problem_events_sse(
    State(store): State<HotDuckDbStore>,
    State(subsystems): State<Arc<SubsystemStatusRegistry>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    let ctx = match authorize_any_read_async(
        &auth,
        &headers,
        &[
            ObsPermission::ProblemsRead,
            ObsPermission::SystemStatusRead,
            ObsPermission::PlatformMaintenanceRead,
            ObsPermission::LogsRead,
            ObsPermission::IngressRead,
        ],
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };

    let can_problems = ctx.has_policy(ObsPermission::ProblemsRead.as_str());
    let can_logs = ctx.has_policy(ObsPermission::LogsRead.as_str());
    let can_ingress = ctx.has_policy(ObsPermission::IngressRead.as_str());
    let can_status = ctx.has_policy(ObsPermission::SystemStatusRead.as_str())
        || ctx.has_policy(ObsPermission::PlatformMaintenanceRead.as_str());
    let redact_status_summary = !ctx.can_read_full_observability();

    let mut pending_events = VecDeque::new();
    let mut known_problems = BTreeMap::new();
    if can_problems {
        let initial_problems =
            collect_causal_problem_cards(&store, &subsystems, DEFAULT_SMARTSCAPE_WINDOW_SECS)
                .await
                .map(|o| o.active_problems)
                .unwrap_or_default();

        for card in initial_problems {
            if let Ok(json_line) = serde_json::to_string(&card) {
                pending_events.push_back(("problem_opened", json_line));
            }
            known_problems.insert(card.problem_id.clone(), card);
        }
    }

    let rx = store.subscribe_events();
    let mut ticker = tokio::time::interval(Duration::from_secs(15));
    ticker.tick().await;

    let stream_state = ObsEventsStreamState {
        store,
        subsystems,
        rx,
        ticker,
        pending_events,
        known_problems,
    };

    let stream = futures_util::stream::unfold(stream_state, move |mut state| async move {
        if let Some((ev_name, payload)) = state.pending_events.pop_front() {
            let ev = Event::default().event(ev_name).data(payload);
            return Some((Ok::<Event, std::convert::Infallible>(ev), state));
        }

        loop {
            tokio::select! {
                recv_res = state.rx.recv() => {
                    match recv_res {
                        Ok(msg) => {
                            if msg.contains("\"log_entry\"") {
                                if !can_logs {
                                    continue;
                                }
                                let ev = Event::default().event("log_entry").data(msg);
                                return Some((Ok(ev), state));
                            } else if msg.contains("\"subsystem_status_changed\"") {
                                if !can_status {
                                    continue;
                                }
                                let payload = if redact_status_summary {
                                    let Ok(mut ev_dto) = serde_json::from_str::<SubsystemStatusChangedEvent>(&msg) else {
                                        continue;
                                    };
                                    ev_dto.summary = ev_dto.state.anonymous_generic_summary().to_string();
                                    let Ok(redacted_json) = serde_json::to_string(&ev_dto) else {
                                        continue;
                                    };
                                    redacted_json
                                } else {
                                    msg
                                };
                                let ev = Event::default().event("subsystem_status_changed").data(payload);
                                return Some((Ok(ev), state));
                            } else if msg.contains("\"problem_id\"") {
                                if !can_problems {
                                    continue;
                                }
                                let (resolved, pid, card_opt) = parse_broadcast_problem_event(&msg);
                                let ev_name = if resolved {
                                    if let Some(id) = pid {
                                        state.known_problems.remove(&id);
                                    }
                                    "problem_resolved"
                                } else {
                                    if let Some(card) = card_opt {
                                        state.known_problems.insert(card.problem_id.clone(), card);
                                    }
                                    "problem_opened"
                                };
                                let ev = Event::default().event(ev_name).data(msg);
                                return Some((Ok(ev), state));
                            } else if msg.contains("\"ingress\"") {
                                if !can_ingress {
                                    continue;
                                }
                                let ev = Event::default().event("ingress_changed").data(msg);
                                return Some((Ok(ev), state));
                            } else {
                                if !can_problems {
                                    continue;
                                }
                                let ev = Event::default().event("message").data(msg);
                                return Some((Ok(ev), state));
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let ev = Event::default().event("heartbeat").data(r#"{"type":"heartbeat"}"#);
                            return Some((Ok(ev), state));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
                _ = state.ticker.tick() => {
                    if can_problems {
                        if let Ok(outcome) = collect_causal_problem_cards(
                            &state.store,
                            &state.subsystems,
                            DEFAULT_SMARTSCAPE_WINDOW_SECS,
                        )
                        .await
                        {
                            let current: BTreeMap<String, crate::analytics::causal::CausalProblemCard> = outcome
                                .active_problems
                                .into_iter()
                                .map(|c| (c.problem_id.clone(), c))
                                .collect();
                            for (pid, old_card) in &state.known_problems {
                                if !current.contains_key(pid) {
                                    let mut resolved = old_card.clone();
                                    resolved.status = "RESOLVED".into();
                                    if let Ok(json_line) = serde_json::to_string(&resolved) {
                                        state.pending_events.push_back(("problem_resolved", json_line));
                                    }
                                }
                            }
                            for (pid, card) in &current {
                                if !state.known_problems.contains_key(pid) {
                                    if let Ok(json_line) = serde_json::to_string(card) {
                                        state.pending_events.push_back(("problem_opened", json_line));
                                    }
                                }
                            }
                            state.known_problems = current;
                        }
                    }
                    if let Some((ev_name, payload)) = state.pending_events.pop_front() {
                        let ev = Event::default().event(ev_name).data(payload);
                        return Some((Ok(ev), state));
                    }
                    let ev = Event::default().event("heartbeat").data(r#"{"type":"heartbeat"}"#);
                    return Some((Ok(ev), state));
                }
            }
        }
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn handle_get_subsystems(
    State(subsystems): State<Arc<SubsystemStatusRegistry>>,
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    let ctx = match authorize_request_async(&auth, &headers, ObsPermission::SystemStatusRead).await
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };
    let upstreams = engine.get_upstream_dtos().await;
    let anonymous_redacted = !ctx.can_read_full_observability();
    let subsystems_clone = Arc::clone(&subsystems);
    let snap = match tokio::task::spawn_blocking(move || {
        subsystems_clone.snapshot(&upstreams, anonymous_redacted, None)
    })
    .await
    {
        Ok(snap) => snap,
        Err(e) => {
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Subsystem status task failed: {e}"),
            );
        }
    };
    no_store_json(StatusCode::OK, &snap)
}

async fn execute_subsystem_maintenance_command(
    subsystems: &SubsystemStatusRegistry,
    engine: &IngressEngine,
    auth: &Arc<dyn ObsAuthVerifier>,
    headers: &HeaderMap,
    subsystem_id: &str,
    build_cmd: impl FnOnce(Option<String>) -> Result<MaintenanceCommand, (StatusCode, String)>,
) -> Response {
    let auth_ctx =
        match authorize_request_async(auth, headers, ObsPermission::PlatformMaintenanceWrite).await
        {
            Ok(ctx) => ctx,
            Err(resp) => return *resp,
        };

    let Some(subsystem) = PlatformSubsystemId::from_str_id(subsystem_id) else {
        return json_error_response(
            StatusCode::NOT_FOUND,
            &format!("Unknown platform subsystem '{subsystem_id}'"),
        );
    };

    let cmd = match build_cmd(auth_ctx.subject) {
        Ok(c) => c,
        Err((status, msg)) => return json_error_response(status, &msg),
    };

    let upstreams = engine.get_upstream_dtos().await;
    let (dto, _ev) = subsystems.apply_maintenance_command(subsystem, cmd, &upstreams, None);
    no_store_json(StatusCode::OK, &dto)
}

async fn handle_put_subsystem_maintenance(
    State(subsystems): State<Arc<SubsystemStatusRegistry>>,
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    AxumPath(subsystem_id): AxumPath<String>,
    payload_res: Result<Json<SubsystemMaintenanceRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    execute_subsystem_maintenance_command(
        &subsystems,
        &engine,
        &auth,
        &headers,
        &subsystem_id,
        move |subject| {
            let Json(mut payload) =
                payload_res.map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
            if payload.actor.is_none() {
                payload.actor = subject;
            }
            payload
                .validate()
                .map_err(|msg| (StatusCode::BAD_REQUEST, msg.to_string()))
        },
    )
    .await
}

async fn handle_delete_subsystem_maintenance(
    State(subsystems): State<Arc<SubsystemStatusRegistry>>,
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    AxumPath(subsystem_id): AxumPath<String>,
) -> Response {
    execute_subsystem_maintenance_command(
        &subsystems,
        &engine,
        &auth,
        &headers,
        &subsystem_id,
        |subject| {
            Ok(MaintenanceCommand::ClearToAuto {
                actor: subject,
                reason: None,
            })
        },
    )
    .await
}

async fn handle_get_monitoring_exclusions(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_any_read_async(
        &auth,
        &headers,
        &[
            ObsPermission::PlatformMaintenanceRead,
            ObsPermission::ProblemsRead,
        ],
    )
    .await
    {
        return *resp;
    }
    let status = MonitoringExclusions::resolve_status(&store);
    no_store_json(StatusCode::OK, &status)
}

async fn handle_put_monitoring_exclusions(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    payload_res: Result<
        Json<MonitoringExclusionsUpdateRequest>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    let auth_ctx =
        match authorize_request_async(&auth, &headers, ObsPermission::PlatformMaintenanceWrite)
            .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return *resp,
        };

    let Json(payload) = match payload_res {
        Ok(p) => p,
        Err(err) => return json_error_response(StatusCode::BAD_REQUEST, &err.to_string()),
    };

    match MonitoringExclusions::apply_update(&store, &payload, auth_ctx.subject.as_deref()) {
        Ok(status) => no_store_json(StatusCode::OK, &status),
        Err(MuObserveError::Validation(msg)) => json_error_response(StatusCode::BAD_REQUEST, &msg),
        Err(err) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

async fn handle_get_ingress_routes(
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::IngressRead).await {
        return *resp;
    }
    let routes = engine.get_route_dtos().await;
    no_store_json(StatusCode::OK, &routes)
}

async fn handle_get_ingress_upstreams(
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::IngressRead).await {
        return *resp;
    }
    let upstreams = engine.get_upstream_dtos().await;
    no_store_json(StatusCode::OK, &upstreams)
}

async fn handle_get_ingress_overview(
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::IngressRead).await {
        return *resp;
    }
    let overview = engine.get_overview_dto().await;
    no_store_json(StatusCode::OK, &overview)
}

#[derive(Debug, Deserialize)]
pub struct IngressRouteCreateRequest {
    pub route_id: String,
    pub path_prefix: String,
    pub upstream_url: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub auth_required: bool,
}

fn validate_upstream_url_ssrf(url_str: &str) -> Result<(), &'static str> {
    if !url_str.starts_with("http://") && !url_str.starts_with("https://") {
        return Err("Invalid scheme: only http:// and https:// are allowed");
    }

    let trimmed = url_str
        .strip_prefix("http://")
        .or_else(|| url_str.strip_prefix("https://"))
        .unwrap_or(url_str);

    let authority = match trimmed.find('/') {
        Some(pos) => &trimmed[..pos],
        None => trimmed,
    };

    let host_port = match authority.rfind('@') {
        Some(pos) => &authority[pos + 1..],
        None => authority,
    };

    let host = if host_port.starts_with('[') {
        let close_bracket = match host_port.find(']') {
            Some(pos) => pos,
            None => return Err("Malformed IPv6 host: missing closing bracket"),
        };
        let raw_host = &host_port[1..close_bracket];
        let remainder = &host_port[close_bracket + 1..];
        if !remainder.is_empty() {
            if let Some(port_str) = remainder.strip_prefix(':') {
                if !port_str.is_empty() && port_str.parse::<u16>().is_err() {
                    return Err("Invalid port in upstream URL");
                }
            } else {
                return Err("Malformed authority: trailing characters after IPv6 bracket");
            }
        }
        raw_host
    } else {
        if host_port.chars().filter(|&c| c == ':').count() >= 2 {
            if let Ok(std::net::IpAddr::V6(ipv6)) = host_port.parse::<std::net::IpAddr>() {
                if ipv6.is_unspecified() || ipv6.is_unicast_link_local() {
                    return Err("SSRF blocked: IPv6 address is link-local or unspecified");
                }
            }
            return Err("Malformed IPv6 host: IPv6 addresses must be bracketed in URLs");
        }
        if let Some(pos) = host_port.find(':') {
            let port_str = &host_port[pos + 1..];
            if !port_str.is_empty() && port_str.parse::<u16>().is_err() {
                return Err("Invalid port in upstream URL");
            }
            &host_port[..pos]
        } else {
            host_port
        }
    };

    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err("Host cannot be empty");
    }

    if host == "169.254.169.254"
        || host.starts_with("169.254.")
        || host == "0.0.0.0"
        || host == "255.255.255.255"
        || host.eq_ignore_ascii_case("metadata.google.internal")
        || host.eq_ignore_ascii_case("instance-data")
    {
        return Err(
            "SSRF blocked: target host is a restricted metadata, link-local, or wildcard address",
        );
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(ipv4) => {
                if ipv4.is_link_local() || ipv4.is_unspecified() || ipv4.is_broadcast() {
                    return Err(
                        "SSRF blocked: IPv4 address is link-local, unspecified, or broadcast",
                    );
                }
            }
            std::net::IpAddr::V6(ipv6) => {
                if ipv6.is_unspecified() || ipv6.is_unicast_link_local() {
                    return Err("SSRF blocked: IPv6 address is link-local or unspecified");
                }
                if let Some(v4) = ipv6.to_ipv4() {
                    if v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.is_broadcast()
                        || v4 == std::net::Ipv4Addr::new(169, 254, 169, 254)
                    {
                        return Err(
                            "SSRF blocked: IPv4-mapped IPv6 address is link-local, unspecified, or metadata",
                        );
                    }
                }
            }
        }
    } else if host_port.starts_with('[') {
        return Err("Malformed IPv6 host: not a valid IPv6 address");
    }

    Ok(())
}

async fn handle_post_ingress_route(
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    payload_res: Result<Json<IngressRouteCreateRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::IngressWrite).await {
        return *resp;
    }

    let Json(payload) = match payload_res {
        Ok(p) => p,
        Err(err) => return err.into_response(),
    };

    if let Err(ssrf_err) = validate_upstream_url_ssrf(&payload.upstream_url) {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": ssrf_err,
                "status": 400
            }),
        );
    }

    if !payload.path_prefix.starts_with('/') {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "path_prefix must start with '/'",
                "status": 400
            }),
        );
    }

    engine.add_route(
        &payload.route_id,
        &payload.path_prefix,
        &payload.upstream_url,
        &payload.service_name,
        payload.strip_prefix,
        payload.auth_required,
    );
    no_store_json(
        StatusCode::CREATED,
        &json!({
            "status": "created",
            "route_id": payload.route_id
        }),
    )
}

async fn handle_post_ingress_tls(
    State(engine): State<Arc<IngressEngine>>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    payload_res: Result<
        Json<crate::ingress::TlsHealthDto>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::IngressWrite).await {
        return *resp;
    }

    let Json(payload) = match payload_res {
        Ok(p) => p,
        Err(err) => return err.into_response(),
    };

    engine.set_tls_health(payload).await;
    no_store_json(
        StatusCode::OK,
        &json!({
            "status": "updated"
        }),
    )
}

async fn handle_ingress_fallback(
    State(engine): State<Arc<IngressEngine>>,
    req: axum::extract::Request,
) -> Response {
    match engine.proxy_request(req).await {
        Ok(resp) => resp,
        Err(e) => axum::response::Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(axum::body::Body::from(format!("Ingress Proxy Error: {e}")))
            .unwrap_or_default(),
    }
}

#[derive(Debug, Deserialize)]
pub struct LogFacetsParams {
    pub q: Option<String>,
    pub token: Option<String>,
    pub severity: Option<String>,
    pub service: Option<String>,
    pub trace_id: Option<String>,
    pub job_id: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub step_ms: Option<u64>,
}

type SevRange = (i32, i32, &'static str);

fn parse_severity_filter(raw: Option<&str>) -> Result<(String, Option<SevRange>), &'static str> {
    let sev_norm = raw.unwrap_or("all").trim().to_ascii_lowercase();
    let range = match sev_norm.as_str() {
        "" | "all" => None,
        "error" | "errors" | "fatal" => Some((17, 24, "ERROR")),
        "warn" | "warning" => Some((13, 16, "WARN")),
        "info" => Some((9, 12, "INFO")),
        "debug" | "trace" => Some((1, 8, "DEBUG")),
        _ => return Err("Invalid severity filter; expected one of: all, error, warn, info, debug"),
    };
    Ok((sev_norm, range))
}

const LOG_FACET_BASE_WHERE: &str = r#"
    (?1 IS NULL OR timestamp_unix_nano >= ?1)
    AND (?2 IS NULL OR timestamp_unix_nano <= ?2)
    AND (?3 IS NULL OR job_id = ?3)
    AND (?4 IS NULL OR trace_id = ?4)
    AND (?5 IS NULL OR (severity_number >= ?5 AND severity_number <= ?6) OR UPPER(severity_text) = ?7 OR (?7 = 'ERROR' AND UPPER(severity_text) = 'FATAL') OR (?7 = 'WARN' AND UPPER(severity_text) = 'WARNING') OR (?7 = 'DEBUG' AND UPPER(severity_text) = 'TRACE'))
"#;

struct FacetSqlFilter<'a> {
    from_ns: Option<i64>,
    to_ns: Option<i64>,
    service: &'a Option<String>,
    job_id: &'a Option<String>,
    trace_id: &'a Option<String>,
    min_sev: Option<i32>,
    max_sev: Option<i32>,
    sev_text: Option<&'a str>,
    token_query: Option<&'a str>,
}

impl<'a> FacetSqlFilter<'a> {
    fn where_clause_and_extra_params(&self, param_start: usize) -> Option<(String, Vec<String>)> {
        let mut next_idx = param_start;
        let mut extra_params = Vec::new();
        let svc_clause = crate::storage::build_service_filter_clause(
            "service_name",
            self.service.as_deref(),
            &mut next_idx,
            &mut extra_params,
        );
        match self.token_query {
            Some(tq) => {
                let clause =
                    build_log_token_search_clause(tq, 3, &mut next_idx, &mut extra_params)?;
                Some((
                    format!("{LOG_FACET_BASE_WHERE} AND {svc_clause} AND {clause}"),
                    extra_params,
                ))
            }
            None => Some((
                format!("{LOG_FACET_BASE_WHERE} AND {svc_clause}"),
                extra_params,
            )),
        }
    }

    fn push_base_params<'b>(&'b self, out: &mut Vec<&'b dyn duckdb::types::ToSql>) {
        out.push(&self.from_ns);
        out.push(&self.to_ns);
        out.push(self.job_id);
        out.push(self.trace_id);
        out.push(&self.min_sev);
        out.push(&self.max_sev);
        out.push(&self.sev_text);
    }
}

fn query_log_facets_data(
    conn: &duckdb::Connection,
    filter: &FacetSqlFilter<'_>,
    step_ms: u64,
    step_ns: i64,
    redactor: &PrivacyRedactor,
) -> LogFacetsResponse {
    let Some((base_where, base_extra_params)) = filter.where_clause_and_extra_params(8) else {
        return LogFacetsResponse {
            total_count: 0,
            services: Vec::new(),
            levels: Vec::new(),
            histogram: Vec::new(),
        };
    };
    let mut base_params: Vec<&dyn duckdb::types::ToSql> =
        Vec::with_capacity(7 + base_extra_params.len());
    filter.push_base_params(&mut base_params);
    for s in &base_extra_params {
        base_params.push(s);
    }

    // Query 1: total_count
    let count_sql = format!("SELECT COUNT(*) FROM v_logs WHERE {base_where}");
    let total_count: u64 = conn
        .query_row(&count_sql, &base_params[..], |r| r.get(0))
        .unwrap_or(0);

    // Query 2: services (redact and merge before top-50 truncation)
    let mut merged_services: BTreeMap<String, u64> = BTreeMap::new();
    let svc_sql = format!(
        "SELECT service_name, COUNT(*) AS cnt FROM v_logs WHERE {base_where} GROUP BY service_name"
    );
    if let Ok(mut stmt) = conn.prepare(&svc_sql) {
        if let Ok(rows) = stmt.query_map(&base_params[..], |r| {
            let raw_svc: String = r.get(0)?;
            let count: i64 = r.get(1)?;
            Ok((redactor.redact_str(&raw_svc), count.max(0) as u64))
        }) {
            for (clean_svc, cnt) in rows.flatten() {
                *merged_services.entry(clean_svc).or_insert(0) += cnt;
            }
        }
    }
    let mut services: Vec<FacetCount> = merged_services
        .into_iter()
        .map(|(name, count)| FacetCount { name, count })
        .collect();
    services.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    services.truncate(50);

    // Query 3: levels
    let mut levels = Vec::new();
    let lvl_sql = format!(
        "SELECT UPPER(severity_text) AS lvl, COUNT(*) AS cnt FROM v_logs WHERE {base_where} GROUP BY lvl ORDER BY cnt DESC"
    );
    if let Ok(mut stmt) = conn.prepare(&lvl_sql) {
        if let Ok(rows) = stmt.query_map(&base_params[..], |r| {
            let lvl: String = r.get(0)?;
            let count: i64 = r.get(1)?;
            Ok(FacetCount {
                name: lvl,
                count: count.max(0) as u64,
            })
        }) {
            for r in rows.flatten() {
                levels.push(r);
            }
        }
    }

    // Query 4: histogram
    let step_ms_i64 = step_ms as i64;
    let Some((hist_where, hist_extra_params)) = filter.where_clause_and_extra_params(10) else {
        return LogFacetsResponse {
            total_count: 0,
            services: Vec::new(),
            levels: Vec::new(),
            histogram: Vec::new(),
        };
    };
    let hist_sql = format!(
        r#"
        SELECT
            (timestamp_unix_nano / ?8) * ?9 AS bucket_ts,
            COUNT(*) AS total_cnt,
            SUM(CASE WHEN severity_number >= 17 OR UPPER(severity_text) IN ('ERROR', 'FATAL', 'CRITICAL') THEN 1 ELSE 0 END) AS err_cnt,
            SUM(CASE WHEN (severity_number >= 13 AND severity_number < 17) OR UPPER(severity_text) IN ('WARN', 'WARNING') THEN 1 ELSE 0 END) AS warn_cnt,
            SUM(CASE WHEN severity_number < 13 OR UPPER(severity_text) IN ('INFO', 'DEBUG', 'TRACE') THEN 1 ELSE 0 END) AS info_cnt
        FROM v_logs
        WHERE {hist_where}
        GROUP BY bucket_ts
        ORDER BY bucket_ts ASC
        LIMIT 500
        "#
    );
    let mut hist_params: Vec<&dyn duckdb::types::ToSql> =
        Vec::with_capacity(9 + hist_extra_params.len());
    filter.push_base_params(&mut hist_params);
    hist_params.push(&step_ns);
    hist_params.push(&step_ms_i64);
    for s in &hist_extra_params {
        hist_params.push(s);
    }

    let mut histogram = Vec::new();
    if let Ok(mut stmt) = conn.prepare(&hist_sql) {
        if let Ok(rows) = stmt.query_map(&hist_params[..], |r| {
            let b_ts: i64 = r.get(0)?;
            let total: i64 = r.get(1)?;
            let errs: i64 = r.get::<_, Option<i64>>(2)?.unwrap_or(0);
            let warns: i64 = r.get::<_, Option<i64>>(3)?.unwrap_or(0);
            let infos: i64 = r.get::<_, Option<i64>>(4)?.unwrap_or(0);
            Ok(LogHistogramBucket {
                bucket_ts_ms: b_ts.max(0) as u64,
                count: total.max(0) as u64,
                error_count: errs.max(0) as u64,
                warn_count: warns.max(0) as u64,
                info_count: infos.max(0) as u64,
            })
        }) {
            for r in rows.flatten() {
                histogram.push(r);
            }
        }
    }

    LogFacetsResponse {
        total_count,
        services,
        levels,
        histogram,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFacetsResponse {
    pub total_count: u64,
    pub services: Vec<FacetCount>,
    pub levels: Vec<FacetCount>,
    pub histogram: Vec<LogHistogramBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FacetCount {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogHistogramBucket {
    pub bucket_ts_ms: u64,
    pub count: u64,
    pub error_count: u64,
    pub warn_count: u64,
    pub info_count: u64,
}

async fn handle_get_log_facets(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    q_res: Result<Query<LogFacetsParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::LogsRead).await {
        return *resp;
    }
    let Query(params) = match q_res {
        Ok(q) => q,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let (_sev_norm, sev_range) = match parse_severity_filter(params.severity.as_deref()) {
        Ok(res) => res,
        Err(msg) => return json_error_response(StatusCode::BAD_REQUEST, msg),
    };

    for val in [&params.service, &params.trace_id, &params.job_id]
        .into_iter()
        .flatten()
    {
        if let Err(msg) = validate_safe_filter_token(val) {
            return json_error_response(StatusCode::BAD_REQUEST, msg);
        }
    }
    if let Some(ref t) = params.token {
        for part in t.split_whitespace() {
            if let Err(e) = validate_safe_filter_token(part) {
                return json_error_response(StatusCode::BAD_REQUEST, e);
            }
        }
    }
    if let Some(ref q) = params.q {
        for part in q.split_whitespace() {
            if let Err(e) = validate_safe_filter_token(part) {
                return json_error_response(StatusCode::BAD_REQUEST, e);
            }
        }
    }

    let conn = match store.lock_conn() {
        Ok(c) => c,
        Err(e) => return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let token_query = params
        .token
        .as_deref()
        .or(params.q.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(tq) = token_query {
        if tokenize_query_text(tq).is_empty() {
            return no_store_json(
                StatusCode::OK,
                &LogFacetsResponse {
                    total_count: 0,
                    services: Vec::new(),
                    levels: Vec::new(),
                    histogram: Vec::new(),
                },
            );
        }
    }

    let step_ms = params.step_ms.unwrap_or(60_000).clamp(1_000, 86_400_000);
    let step_ns = (step_ms as i64) * 1_000_000;
    let from_ns = params.from.map(|f| f.max(0).saturating_mul(1_000_000));
    let to_ns = params.to.map(|t| t.max(0).saturating_mul(1_000_000));

    let (min_sev, max_sev, sev_text) = match sev_range {
        Some((min_n, max_n, txt)) => (Some(min_n), Some(max_n), Some(txt)),
        None => (None, None, None),
    };

    let redactor = PrivacyRedactor::new();
    let filter = FacetSqlFilter {
        from_ns,
        to_ns,
        service: &params.service,
        job_id: &params.job_id,
        trace_id: &params.trace_id,
        min_sev,
        max_sev,
        sev_text,
        token_query,
    };
    let resp = query_log_facets_data(&conn, &filter, step_ms, step_ns, &redactor);

    no_store_json(StatusCode::OK, &resp)
}

async fn handle_get_traces(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    q_res: Result<Query<TraceListQueryParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::TracesRead).await {
        return *resp;
    }
    let Query(params) = match q_res {
        Ok(q) => q,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let filter = match params.filter.as_deref() {
        Some(raw) => match TraceListFilter::parse_param(raw) {
            Ok(f) => f,
            Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
        },
        None => TraceListFilter::All,
    };

    if let Some(st) = params.status.as_deref() {
        if !matches!(
            st.trim().to_ascii_lowercase().as_str(),
            "all" | "ok" | "error" | "errors"
        ) {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "Invalid status filter; expected one of: all, ok, error",
            );
        }
    }

    for val in [&params.service, &params.job_id, &params.digest]
        .into_iter()
        .flatten()
    {
        if let Err(msg) = validate_safe_filter_token(val) {
            return json_error_response(StatusCode::BAD_REQUEST, msg);
        }
    }

    let limit = match params.limit {
        Some(0) | Some(101..) => {
            return json_error_response(StatusCode::BAD_REQUEST, "limit must be between 1 and 100")
        }
        Some(l) => l,
        None => 50,
    };

    let query = TraceListQuery {
        filter,
        service: params.service,
        status: params.status.map(|s| {
            if s.eq_ignore_ascii_case("errors") {
                "ERROR".to_string()
            } else {
                s
            }
        }),
        job_id: params.job_id,
        digest: params.digest,
        limit,
    };

    match tokio::task::spawn_blocking(move || list_trace_summaries(&store, &query)).await {
        Ok(Ok(resp)) => no_store_json(StatusCode::OK, &resp),
        Ok(Err(e)) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        Err(e) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn handle_get_trace_purepath(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    AxumPath(trace_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::TracesRead).await {
        return *resp;
    }
    if let Err(msg) = validate_safe_filter_token(&trace_id) {
        return json_error_response(StatusCode::BAD_REQUEST, msg);
    }

    match compute_purepath_waterfall(&store, &trace_id) {
        Ok(Some(pp)) => no_store_json(StatusCode::OK, &pp),
        Ok(None) => json_error_response(
            StatusCode::NOT_FOUND,
            &format!("Trace '{trace_id}' not found"),
        ),
        Err(e) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn handle_get_logs(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    q_res: Result<Query<LogsQueryParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let ctx = match authorize_request_async(&auth, &headers, ObsPermission::LogsRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };
    let Query(params) = match q_res {
        Ok(q) => q,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let (sev_norm, min_sev_range) = match parse_severity_filter(params.severity.as_deref()) {
        Ok(res) => res,
        Err(msg) => return json_error_response(StatusCode::BAD_REQUEST, msg),
    };

    if let Some(svc) = &params.service {
        if let Err(msg) = validate_safe_filter_token(svc) {
            return json_error_response(StatusCode::BAD_REQUEST, msg);
        }
    }
    if let Some(tid) = &params.trace_id {
        if let Err(msg) = validate_safe_filter_token(tid) {
            return json_error_response(StatusCode::BAD_REQUEST, msg);
        }
    }
    if let Some(jid) = &params.job_id {
        if let Err(msg) = validate_safe_filter_token(jid) {
            return json_error_response(StatusCode::BAD_REQUEST, msg);
        }
    }
    let token_query = params.token.as_deref().or(params.q.as_deref());
    if let Some(tq) = token_query {
        for part in tq.split_whitespace() {
            if let Err(msg) = validate_safe_filter_token(part) {
                return json_error_response(StatusCode::BAD_REQUEST, msg);
            }
        }
    }

    let max_limit = 500;
    let limit = match params.limit {
        Some(0) => {
            return json_error_response(StatusCode::BAD_REQUEST, "limit must be between 1 and 500")
        }
        Some(l) if l > max_limit => {
            return json_error_response(StatusCode::BAD_REQUEST, "limit must be between 1 and 500")
        }
        Some(l) => l,
        None if params.job_id.is_some() => 200,
        None => 50,
    };

    let before_cursor = match params.before.as_deref() {
        Some(raw) => match parse_log_cursor(raw) {
            Ok(c) => Some(c),
            Err(msg) => return json_error_response(StatusCode::BAD_REQUEST, msg),
        },
        None => None,
    };

    let from_ns = params.from.map(|f| f.max(0).saturating_mul(1_000_000));
    let to_ns = params.to.map(|t| t.max(0).saturating_mul(1_000_000));

    let unredacted_read = ctx.has_unredacted_read();
    let sev_range_owned = min_sev_range.map(|(min_n, max_n, txt)| (min_n, max_n, txt.to_string()));
    let service_owned = params.service;
    let trace_id_owned = params.trace_id;
    let job_id_owned = params.job_id;
    let token_query_owned = params.token.or(params.q);

    match tokio::task::spawn_blocking(move || {
        let redactor = PrivacyRedactor::for_unredacted_read(unredacted_read);
        let sev_ref = sev_range_owned
            .as_ref()
            .map(|(min_n, max_n, txt)| (*min_n, *max_n, txt.as_str()));
        query_sanitized_logs_paginated_with_redactor(
            &store,
            &sev_norm,
            sev_ref,
            service_owned.as_deref(),
            trace_id_owned.as_deref(),
            job_id_owned.as_deref(),
            token_query_owned.as_deref(),
            from_ns,
            to_ns,
            before_cursor,
            limit,
            &redactor,
        )
    })
    .await
    {
        Ok(Ok(resp)) => no_store_json(StatusCode::OK, &resp),
        Ok(Err(e)) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        Err(e) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn handle_get_job_log(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    let ctx = match authorize_request_async(&auth, &headers, ObsPermission::LogsRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };
    if let Err(msg) = validate_safe_filter_token(&job_id) {
        return json_error_response(StatusCode::BAD_REQUEST, msg);
    }

    let redactor = PrivacyRedactor::for_unredacted_read(ctx.has_unredacted_read());
    match store.query_sanitized_job_log_with_redactor(&job_id, &redactor) {
        Ok(Some(body)) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Ok(None) => json_error_response(
            StatusCode::NOT_FOUND,
            &format!("Job log for '{job_id}' not found"),
        ),
        Err(e) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Queries `v_logs` using fixed parameterized SQL filters and applies
/// the 3-stage [`PrivacyRedactor`].
pub fn query_sanitized_logs(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    limit: usize,
) -> Result<LogsQueryResponse, MuObserveError> {
    query_sanitized_logs_with_job(
        store,
        severity_label,
        sev_range,
        service_filter,
        trace_id_filter,
        None,
        limit,
    )
}

/// Queries `v_logs` with optional `job_id_filter`, applying the 3-stage [`PrivacyRedactor`]
/// to both OTLP collector logs and line-indexed CI stage logs.
#[allow(clippy::too_many_arguments)]
pub fn query_sanitized_logs_with_job(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    limit: usize,
) -> Result<LogsQueryResponse, MuObserveError> {
    query_sanitized_logs_with_token(
        store,
        severity_label,
        sev_range,
        service_filter,
        trace_id_filter,
        job_id_filter,
        None,
        limit,
    )
}

/// Queries `v_logs` and optional inverted-index token search (`log_inverted_index`),
/// applying the 3-stage [`PrivacyRedactor`].
#[allow(clippy::too_many_arguments)]
pub fn query_sanitized_logs_with_token(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    token_query: Option<&str>,
    limit: usize,
) -> Result<LogsQueryResponse, MuObserveError> {
    query_sanitized_logs_with_token_and_bounds(
        store,
        severity_label,
        sev_range,
        service_filter,
        trace_id_filter,
        job_id_filter,
        token_query,
        None,
        None,
        limit,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn query_sanitized_logs_with_token_and_bounds(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    token_query: Option<&str>,
    from_ns: Option<i64>,
    to_ns: Option<i64>,
    limit: usize,
) -> Result<LogsQueryResponse, MuObserveError> {
    query_sanitized_logs_paginated(
        store,
        severity_label,
        sev_range,
        service_filter,
        trace_id_filter,
        job_id_filter,
        token_query,
        from_ns,
        to_ns,
        None,
        limit,
    )
}

/// Queries `v_logs` with optional keyset cursor pagination (`before`), applying the 3-stage
/// [`PrivacyRedactor`] and returning `(logs, next_cursor, has_more, total_matched)`.
#[allow(clippy::too_many_arguments)]
pub fn query_sanitized_logs_paginated(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    token_query: Option<&str>,
    from_ns: Option<i64>,
    to_ns: Option<i64>,
    before: Option<LogPageCursor>,
    limit: usize,
) -> Result<LogsQueryResponse, MuObserveError> {
    let redactor = PrivacyRedactor::new();
    query_sanitized_logs_paginated_with_redactor(
        store,
        severity_label,
        sev_range,
        service_filter,
        trace_id_filter,
        job_id_filter,
        token_query,
        from_ns,
        to_ns,
        before,
        limit,
        &redactor,
    )
}

/// Queries `v_logs` with optional keyset cursor pagination (`before`), selecting privacy masking
/// vs credential-only scrubbing from `auth_ctx.has_unredacted_read()`.
#[allow(clippy::too_many_arguments)]
pub fn query_sanitized_logs_paginated_for_auth(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    token_query: Option<&str>,
    from_ns: Option<i64>,
    to_ns: Option<i64>,
    before: Option<LogPageCursor>,
    limit: usize,
    auth_ctx: &crate::server::auth::AuthContext,
) -> Result<LogsQueryResponse, MuObserveError> {
    let redactor = PrivacyRedactor::for_unredacted_read(auth_ctx.has_unredacted_read());
    query_sanitized_logs_paginated_with_redactor(
        store,
        severity_label,
        sev_range,
        service_filter,
        trace_id_filter,
        job_id_filter,
        token_query,
        from_ns,
        to_ns,
        before,
        limit,
        &redactor,
    )
}

/// Queries `v_logs` with optional keyset cursor pagination (`before`) using an explicit [`PrivacyRedactor`].
#[allow(clippy::too_many_arguments)]
pub fn query_sanitized_logs_paginated_with_redactor(
    store: &HotDuckDbStore,
    severity_label: &str,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    token_query: Option<&str>,
    from_ns: Option<i64>,
    to_ns: Option<i64>,
    before: Option<LogPageCursor>,
    limit: usize,
    redactor: &PrivacyRedactor,
) -> Result<LogsQueryResponse, MuObserveError> {
    let bounded_limit = limit.clamp(1, 500);

    let (mut logs, has_more, total_matched) =
        if let Some(tq) = token_query.map(str::trim).filter(|s| !s.is_empty()) {
            store.search_logs_by_token_paginated_with_redactor(
                tq,
                sev_range,
                service_filter,
                trace_id_filter,
                job_id_filter,
                from_ns,
                to_ns,
                before,
                bounded_limit,
                redactor,
            )?
        } else {
            query_v_logs_rows(
                store,
                redactor,
                sev_range,
                service_filter,
                trace_id_filter,
                job_id_filter,
                from_ns,
                to_ns,
                before,
                bounded_limit,
            )?
        };

    logs.sort_by(|a, b| {
        b.timestamp_unix_nano
            .cmp(&a.timestamp_unix_nano)
            .then_with(|| b.line_no.cmp(&a.line_no))
            .then_with(|| b.dedup_hash.cmp(&a.dedup_hash))
    });
    logs.truncate(bounded_limit);

    let next_cursor = if has_more {
        logs.last()
            .map(|last| format_log_cursor(last.timestamp_unix_nano, last.line_no, last.dedup_hash))
    } else {
        None
    };

    Ok(LogsQueryResponse {
        severity: if severity_label.is_empty() {
            "all".to_string()
        } else {
            severity_label.to_string()
        },
        total: logs.len(),
        logs,
        next_cursor,
        has_more,
        total_matched: Some(total_matched),
    })
}

#[allow(clippy::too_many_arguments)]
fn query_v_logs_rows(
    store: &HotDuckDbStore,
    redactor: &PrivacyRedactor,
    sev_range: Option<(i32, i32, &str)>,
    service_filter: Option<&str>,
    trace_id_filter: Option<&str>,
    job_id_filter: Option<&str>,
    from_ns: Option<i64>,
    to_ns: Option<i64>,
    before: Option<LogPageCursor>,
    bounded_limit: usize,
) -> Result<(Vec<ConsoleLogItem>, bool, u64), MuObserveError> {
    let conn = store.lock_conn()?;
    let (min_sev, max_sev, sev_text) = match sev_range {
        Some((min_n, max_n, txt)) => (Some(min_n), Some(max_n), Some(txt)),
        None => (None, None, None),
    };

    let mut next_param_idx = 8usize;
    let mut svc_params = Vec::new();
    let svc_clause = crate::storage::build_service_filter_clause(
        "service_name",
        service_filter,
        &mut next_param_idx,
        &mut svc_params,
    );

    let base_where = format!(
        r#"
        (?1 IS NULL OR trace_id = ?1)
          AND (?2 IS NULL OR job_id = ?2)
          AND (?3 IS NULL OR (severity_number >= ?3 AND severity_number <= ?4) OR UPPER(severity_text) = ?5 OR (?5 = 'ERROR' AND UPPER(severity_text) = 'FATAL') OR (?5 = 'WARN' AND UPPER(severity_text) = 'WARNING') OR (?5 = 'DEBUG' AND UPPER(severity_text) = 'TRACE'))
          AND {svc_clause}
          AND (?6 IS NULL OR timestamp_unix_nano >= ?6)
          AND (?7 IS NULL OR timestamp_unix_nano <= ?7)
    "#
    );

    let mut count_params: Vec<&dyn duckdb::types::ToSql> = Vec::with_capacity(7 + svc_params.len());
    count_params.push(&trace_id_filter);
    count_params.push(&job_id_filter);
    count_params.push(&min_sev);
    count_params.push(&max_sev);
    count_params.push(&sev_text);
    count_params.push(&from_ns);
    count_params.push(&to_ns);
    for s in &svc_params {
        count_params.push(s);
    }

    let count_sql = format!("SELECT COUNT(*) FROM v_logs WHERE {base_where}");
    let total_matched: u64 = conn
        .query_row(&count_sql, &count_params[..], |r| r.get::<_, i64>(0))
        .map(|c| c.max(0) as u64)?;

    let (cursor_clause, cursor_vals) = append_log_cursor_clause(before, &mut next_param_idx);
    let lim_idx = next_param_idx;
    let lim = (bounded_limit + 1) as i64;

    let rows_sql = format!(
        r#"
        SELECT
            timestamp_unix_nano, trace_id, span_id, severity_number, severity_text,
            service_name, node_id, body, attributes_json, job_id, stage_id,
            COALESCE(line_no, 0::UINTEGER), COALESCE(stream, 1::UTINYINT), COALESCE(dedup_hash, 0::UBIGINT)
        FROM v_logs
        WHERE {base_where}
          {cursor_clause}
        ORDER BY timestamp_unix_nano DESC, COALESCE(line_no, 0::UINTEGER) DESC, COALESCE(dedup_hash, 0::UBIGINT) DESC
        LIMIT ?{lim_idx}
        "#
    );

    let mut param_refs: Vec<&dyn duckdb::types::ToSql> = Vec::with_capacity(count_params.len() + 4);
    param_refs.extend_from_slice(&count_params);
    push_cursor_params(&cursor_vals, &mut param_refs);
    param_refs.push(&lim);

    let mut stmt = conn.prepare(&rows_sql)?;
    let rows = stmt.query_map(&param_refs[..], |r| map_v_logs_row(r, redactor))?;

    let mut logs = Vec::with_capacity(bounded_limit + 1);
    for r in rows {
        logs.push(r?);
    }
    let has_more = logs.len() > bounded_limit;
    if has_more {
        logs.truncate(bounded_limit);
    }
    Ok((logs, has_more, total_matched))
}

/// Retrieves and 3-stage sanitizes the full execution log for `job_id` reconstructed line-by-line
/// from `v_logs`.
pub fn query_sanitized_job_log(
    store: &HotDuckDbStore,
    job_id: &str,
) -> Result<Option<String>, MuObserveError> {
    store.query_sanitized_job_log(job_id)
}

async fn handle_get_metrics(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
    q_res: Result<Query<MetricsQueryParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::MetricsRead).await {
        return *resp;
    }
    let Query(params) = match q_res {
        Ok(q) => q,
        Err(e) => return json_error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let metric_raw = params.metric.as_deref().unwrap_or("all").trim();
    let metric_filter: Option<&str> = match metric_raw {
        "" | "all" => None,
        "cpu_utilization" | "cpu.utilization" => Some("cpu.utilization"),
        "memlock_usage" | "memlock.used_bytes" => Some("memlock.used_bytes"),
        "decode_tok_s" | "k3.decode.tok_s" => Some("k3.decode.tok_s"),
        "kv_cache_bytes" | "k3.kv_cache.bytes" => Some("k3.kv_cache.bytes"),
        "request_latency_ms" | "http.server.duration" => Some("http.server.duration"),
        "bench_ns_per_iter" => Some("bench_ns_per_iter"),
        _ => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "Invalid metric enum; expected one of: all, cpu_utilization, memlock_usage, decode_tok_s, kv_cache_bytes, request_latency_ms, bench_ns_per_iter",
            )
        }
    };

    let window_raw = params.window.as_deref().unwrap_or("1h").trim();
    let window_secs: u64 = match window_raw {
        "5m" | "300" => 300,
        "15m" | "900" => 900,
        "" | "1h" | "3600" => 3600,
        "6h" | "21600" => 21_600,
        "24h" | "86400" => 86_400,
        "7d" | "604800" => 604_800,
        _ => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "Invalid window enum; expected one of: 5m, 15m, 1h, 6h, 24h, 7d",
            )
        }
    };

    let cluster_raw = params.cluster.as_deref().unwrap_or("all").trim();
    let cluster_filter: Option<&str> = match cluster_raw {
        "" | "all" => None,
        "X100" | "x100" => Some("X100"),
        "A100" | "a100" => Some("A100"),
        "x86_64" => Some("x86_64"),
        _ => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "Invalid cluster enum; expected one of: all, X100, A100, x86_64",
            )
        }
    };

    let limit = match params.limit {
        Some(0) | Some(101..) => {
            return json_error_response(StatusCode::BAD_REQUEST, "limit must be between 1 and 100")
        }
        Some(l) => l,
        None => 60,
    };

    match query_sanitized_metrics(
        &store,
        metric_raw,
        metric_filter,
        window_raw,
        window_secs,
        cluster_filter,
        limit,
    ) {
        Ok(resp) => no_store_json(StatusCode::OK, &resp),
        Err(e) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Queries `v_metrics` and `v_benchmarks` using fixed enum parameters and returns sanitized
/// timeseries points with exemplar `trace_id` links and cluster efficiency summaries.
pub fn query_sanitized_metrics(
    store: &HotDuckDbStore,
    metric_label: &str,
    metric_filter: Option<&str>,
    window_label: &str,
    window_secs: u64,
    cluster_filter: Option<&str>,
    limit: usize,
) -> Result<MetricsTimeseriesResponse, MuObserveError> {
    let redactor = PrivacyRedactor::new();
    let conn = store.lock_conn()?;
    let bounded_limit = limit.clamp(1, 100) as i64;

    let max_ts: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(timestamp_unix_nano), 0) FROM v_metrics",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let cutoff_ts = if max_ts > 0 {
        max_ts.saturating_sub((window_secs as i64).saturating_mul(1_000_000_000))
    } else {
        0
    };

    let mut stmt = conn.prepare(
        r#"
        SELECT
            timestamp_unix_nano, service_name, node_id, metric_name, metric_unit,
            value_f64, arch, cpu_cluster, vlen_bits, memlock_used_bytes,
            memlock_limit_bytes, trace_id, span_id, attributes_json
        FROM v_metrics
        WHERE timestamp_unix_nano >= ?1
          AND (?2 IS NULL OR metric_name = ?2)
          AND (?3 IS NULL OR cpu_cluster = ?3 OR arch = ?3)
        ORDER BY timestamp_unix_nano DESC
        LIMIT ?4
        "#,
    )?;

    let rows = stmt.query_map(
        params![cutoff_ts, metric_filter, cluster_filter, bounded_limit],
        |r| {
            let ts_ns: i64 = r.get(0)?;
            let raw_svc: String = r.get(1)?;
            let raw_node: String = r.get(2)?;
            let vlen: Option<i32> = r.get(8)?;
            let mem_used: Option<i64> = r.get(9)?;
            let mem_limit: Option<i64> = r.get(10)?;
            let raw_attrs: String = r.get(13)?;
            let clean_svc = redactor.redact_str(&raw_svc);
            Ok(MetricTimeseriesPoint {
                timestamp_unix_nano: ts_ns,
                timestamp_ms: ts_ns / 1_000_000,
                service: clean_svc.clone(),
                service_name: clean_svc,
                node_id: redactor.redact_host(&raw_node),
                metric_name: r.get(3)?,
                metric_unit: r.get(4)?,
                value_f64: r.get(5)?,
                arch: r.get(6)?,
                cpu_cluster: r.get(7)?,
                vlen_bits: vlen.map(|v| v.max(0) as u32),
                memlock_used_bytes: mem_used.map(|v| v.max(0) as u64),
                memlock_limit_bytes: mem_limit.map(|v| v.max(0) as u64),
                exemplar_trace_id: r.get(11)?,
                exemplar_span_id: r.get(12)?,
                attributes: redactor.redact_attributes_json(&raw_attrs),
            })
        },
    )?;

    let mut series = Vec::new();
    for r in rows {
        series.push(r?);
    }
    drop(stmt);

    let mut eff_stmt = conn.prepare(
        r#"
        SELECT
            arch,
            cpu_cluster,
            vlen_bits,
            COUNT(*) AS run_count,
            AVG(ns_per_iter) AS avg_ns,
            MIN(ns_per_iter) AS min_ns,
            MAX(ns_per_iter) AS max_ns
        FROM v_benchmarks
        GROUP BY arch, cpu_cluster, vlen_bits
        ORDER BY avg_ns ASC
        "#,
    )?;
    let eff_rows = eff_stmt.query_map([], |r| {
        let vlen_i32: i32 = r.get(2)?;
        Ok(ClusterEfficiencyItem {
            arch: r.get(0)?,
            cpu_cluster: r.get(1)?,
            vlen_bits: vlen_i32.max(0) as u32,
            run_count: r.get::<_, i64>(3)?.max(0) as u64,
            avg_ns_per_iter: r.get(4)?,
            min_ns_per_iter: r.get(5)?,
            max_ns_per_iter: r.get(6)?,
        })
    })?;
    let mut cluster_efficiency = Vec::new();
    for er in eff_rows {
        cluster_efficiency.push(er?);
    }

    Ok(MetricsTimeseriesResponse {
        metric: if metric_label.is_empty() {
            "all".to_string()
        } else {
            metric_label.to_string()
        },
        window: if window_label.is_empty() {
            "1h".to_string()
        } else {
            window_label.to_string()
        },
        window_secs,
        total: series.len(),
        series,
        cluster_efficiency,
    })
}

async fn handle_get_store_status(
    State(store): State<HotDuckDbStore>,
    State(auth): State<Arc<dyn ObsAuthVerifier>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_request_async(&auth, &headers, ObsPermission::StoreRead).await {
        return *resp;
    }
    match collect_storage_health_status(&store) {
        Ok(status) => no_store_json(StatusCode::OK, &status),
        Err(e) => json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Collects sanitized storage health metrics across `HotDuckDbStore` and cold Zstd Parquet
/// partitions (`M6.4`, `#47`–`#49`) without exposing any filesystem paths or SQL queries.
pub fn collect_storage_health_status(
    store: &HotDuckDbStore,
) -> Result<StoreStatusResponse, MuObserveError> {
    let total_spans = store.count_rows("v_traces")?;
    let total_logs = store.count_rows("v_logs")?;
    let total_metric_points = store.count_rows("v_metrics")?;
    let total_test_runs = store.count_rows("v_tests")?;
    let total_benchmark_runs = store.count_rows("v_benchmarks")?;

    let hot_spans = store.count_rows("otel_spans")?;
    let hot_logs = store.count_rows("otel_logs")?;
    let hot_metric_points = store.count_rows("otel_metrics")?;

    let cold_spans = total_spans.saturating_sub(hot_spans);
    let cold_logs = total_logs.saturating_sub(hot_logs);
    let cold_metric_points = total_metric_points.saturating_sub(hot_metric_points);

    let hot_duckdb_bytes = store
        .db_path()
        .and_then(|p| std::fs::metadata(p).ok().map(|m| m.len()))
        .unwrap_or_else(|| (hot_spans + hot_logs + hot_metric_points).saturating_mul(256));

    let (parquet_segments, cold_parquet_bytes) = store
        .parquet_root()
        .map(scan_parquet_stats)
        .unwrap_or((0, 0));

    let storage_bytes = hot_duckdb_bytes.saturating_add(cold_parquet_bytes);
    let estimated_compression_ratio = if parquet_segments > 0 { 4.2 } else { 1.0 };

    Ok(StoreStatusResponse {
        total_spans,
        total_logs,
        total_metric_points,
        total_test_runs,
        total_benchmark_runs,
        hot_spans,
        hot_logs,
        hot_metric_points,
        cold_spans,
        cold_logs,
        cold_metric_points,
        parquet_segments,
        storage_bytes,
        hot_duckdb_bytes,
        cold_parquet_bytes,
        compression_codec: "ZSTD".to_string(),
        estimated_compression_ratio,
        retention_days: DEFAULT_HOT_RETENTION_DAYS,
        cold_ttl_days: 60,
        healthy: true,
    })
}

fn scan_parquet_stats(root: &Path) -> (u64, u64) {
    if !root.exists() {
        return (0, 0);
    }
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("parquet") {
                    files = files.saturating_add(1);
                    if let Ok(meta) = std::fs::metadata(&path) {
                        bytes = bytes.saturating_add(meta.len());
                    }
                }
            }
        }
    }
    (files, bytes)
}

fn validate_safe_filter_token(input: &str) -> Result<(), &'static str> {
    if input.bytes().any(|b| b < 32 || b == 127) {
        return Err("Control characters are forbidden in filter parameters");
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Filter parameter cannot be empty");
    }
    if trimmed.len() > 256 {
        return Err("Filter parameter exceeds maximum length (256)");
    }
    if trimmed.contains("--")
        || trimmed.contains("/*")
        || trimmed.contains("*/")
        || trimmed.contains(';')
    {
        return Err("SQL comment and delimiter tokens are forbidden in filter parameters");
    }
    for b in trimmed.bytes() {
        if !(b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b':'
                    | b'/'
                    | b'"'
                    | b'\''
                    | b'*'
                    | b'?'
                    | b'='
                    | b'<'
                    | b'>'
                    | b'+'
                    | b'%'
                    | b'@'
                    | b'#'
                    | b'~'
                    | b'['
                    | b']'
                    | b'('
                    | b')'
                    | b'!'
                    | b','
            ))
        {
            return Err("Filter parameter contains disallowed SQL metacharacters");
        }
    }
    Ok(())
}

fn no_store_json<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(payload)).into_response()
}

fn json_error_response(status: StatusCode, message: &str) -> Response {
    let redactor = PrivacyRedactor::new();
    let clean_msg = redactor.redact_str(message);
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "error": clean_msg,
            "status": status.as_u16()
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_safe_filter_token_comparison_operators() {
        assert!(validate_safe_filter_token("rate>10").is_ok());
        assert!(validate_safe_filter_token("duration<50").is_ok());
        assert!(validate_safe_filter_token("latency_ms>=100").is_ok());
        assert!(validate_safe_filter_token("count<=5").is_ok());
        assert!(validate_safe_filter_token("status<>200").is_ok());
        assert!(validate_safe_filter_token("burn_rate>1.5").is_ok());
        assert!(validate_safe_filter_token("cpu<80%").is_ok());
        assert!(validate_safe_filter_token("<tag>").is_ok());
        assert!(validate_safe_filter_token(">100").is_ok());
    }

    #[test]
    fn test_validate_safe_filter_token_valid_tokens() {
        assert!(validate_safe_filter_token("service:checkout").is_ok());
        assert!(validate_safe_filter_token("service:\"checkout\"").is_ok());
        assert!(validate_safe_filter_token("error*").is_ok());
        assert!(validate_safe_filter_token("test?").is_ok());
        assert!(validate_safe_filter_token("[stage-1]").is_ok());
        assert!(validate_safe_filter_token("(group-a)").is_ok());
        assert!(validate_safe_filter_token("app:\"web\"").is_ok());
        assert!(validate_safe_filter_token("tag#prod").is_ok());
        assert!(validate_safe_filter_token("a+b").is_ok());
        assert!(validate_safe_filter_token("fuzzy~2").is_ok());
        assert!(validate_safe_filter_token("key=value").is_ok());
        assert!(validate_safe_filter_token("val!error").is_ok());
        assert!(validate_safe_filter_token("a,b,c").is_ok());
        assert!(validate_safe_filter_token("@user").is_ok());
        assert!(validate_safe_filter_token("job_123-abc.xyz/endpoint").is_ok());
    }

    #[test]
    fn test_validate_safe_filter_token_rejects_sql_delimiters_and_comments() {
        assert_eq!(
            validate_safe_filter_token("rate>10; DROP TABLE v_logs;"),
            Err("SQL comment and delimiter tokens are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token(";"),
            Err("SQL comment and delimiter tokens are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>10--comment"),
            Err("SQL comment and delimiter tokens are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("duration<50/*inline*/"),
            Err("SQL comment and delimiter tokens are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("*/dangling"),
            Err("SQL comment and delimiter tokens are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("<!--xml-->"),
            Err("SQL comment and delimiter tokens are forbidden in filter parameters")
        );
    }

    #[test]
    fn test_validate_safe_filter_token_rejects_control_characters() {
        assert_eq!(
            validate_safe_filter_token("rate>10\n"),
            Err("Control characters are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>10\0"),
            Err("Control characters are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>10\t"),
            Err("Control characters are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>10\r"),
            Err("Control characters are forbidden in filter parameters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>10\x7F"),
            Err("Control characters are forbidden in filter parameters")
        );
    }

    #[test]
    fn test_validate_safe_filter_token_rejects_disallowed_metacharacters() {
        assert_eq!(
            validate_safe_filter_token("`rate`>10"),
            Err("Filter parameter contains disallowed SQL metacharacters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>10||1=1"),
            Err("Filter parameter contains disallowed SQL metacharacters")
        );
        assert_eq!(
            validate_safe_filter_token("rate>\\10"),
            Err("Filter parameter contains disallowed SQL metacharacters")
        );
        assert_eq!(
            validate_safe_filter_token("$rate>10"),
            Err("Filter parameter contains disallowed SQL metacharacters")
        );
        assert_eq!(
            validate_safe_filter_token("{rate>10}"),
            Err("Filter parameter contains disallowed SQL metacharacters")
        );
    }

    #[test]
    fn test_validate_safe_filter_token_boundary_conditions() {
        assert_eq!(
            validate_safe_filter_token(""),
            Err("Filter parameter cannot be empty")
        );
        assert_eq!(
            validate_safe_filter_token("   "),
            Err("Filter parameter cannot be empty")
        );
        let exact_256 = "a".repeat(256);
        assert!(validate_safe_filter_token(&exact_256).is_ok());
        let over_256 = "a".repeat(257);
        assert_eq!(
            validate_safe_filter_token(&over_256),
            Err("Filter parameter exceeds maximum length (256)")
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_trailing_slash_native_routes_and_unmounted_obs_paths_avoid_508_loop() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let ingress = IngressEngine::new(store.clone(), "node-a".into());
        let router = build_console_api_router_with_ingress(store.clone(), ingress.clone());

        for path in [
            "/api/obs/v1/status/subsystems/",
            "/api/v1/status/subsystems/",
            "/api/obs/v1/smartscape/",
            "/api/v1/smartscape/",
            "/api/obs/v1/problems/",
            "/api/v1/problems/",
            "/api/obs/v1/traces/",
            "/api/v1/traces/",
            "/api/obs/v1/logs/",
            "/api/v1/logs/",
            "/api/obs/v1/logs/facets/",
            "/api/v1/logs/facets/",
            "/api/obs/v1/metrics/",
            "/api/v1/metrics/timeseries/",
            "/api/obs/v1/store/status/",
            "/api/v1/store/status/",
            "/api/obs/v1/ingress/overview/",
            "/api/v1/ingress/overview/",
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
                .expect("router oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "trailing-slash native endpoint {path} must resolve with 200 OK"
            );
        }

        // Unmounted /api/obs/v1/* paths must return 404 Not Found rather than 508 Loop Detected
        for unmounted in [
            "/api/obs/v1/causal-problems",
            "/api/obs/v1/diagnosis/problems",
            "/api/obs/v1/nonexistent/",
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(unmounted)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .expect("router oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "unmounted path {unmounted} must return 404 Not Found"
            );
        }

        // Verify zero mu-ingress spans (including ERROR spans) were created by trailing-slash
        // native mounts or unmounted /api/obs/* self-proxy guards.
        let conn = store.lock_conn().expect("lock conn");
        let ingress_span_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM v_traces WHERE service_name = 'mu-ingress'",
                [],
                |r| r.get(0),
            )
            .expect("count mu-ingress spans");
        assert_eq!(ingress_span_count, 0);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_logs_keyset_cursor_pagination_identical_timestamps_and_search() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use mu_observable_ipc::OtelLogEntry;
        use std::collections::HashSet;
        use tower::ServiceExt;

        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let base_ts = 1_700_000_100_000_000_000i64;
        let mut entries = Vec::with_capacity(650);
        for i in 0..650usize {
            // Burst groups of 10 logs share identical timestamps to test composite keyset tie-breaking
            let ts = base_ts + ((i / 10) as i64) * 1_000_000;
            entries.push(OtelLogEntry {
                timestamp_unix_nano: ts,
                trace_id: format!("tr-page-{i:04}"),
                span_id: format!("sp-page-{i:04}"),
                severity_number: if i % 20 == 0 { 17 } else { 9 },
                severity_text: if i % 20 == 0 { "ERROR" } else { "INFO" }.into(),
                service_name: "mu-registry".into(),
                node_id: "node-a".into(),
                body: format!("burst_item index={i:04}"),
                attributes_json: format!(r#"{{"line_no":{},"stream":1}}"#, (i % 10) + 1),
                job_id: Some(format!("job-grp-{}", i / 10)),
                stage_id: None,
            });
        }
        store.insert_logs(&entries).expect("insert 650 logs");
        let app = build_console_api_router(store);

        // 1. Page through all 650 logs using limit=200 and before=<next_cursor>
        let mut cursor: Option<String> = None;
        let mut collected_traces = HashSet::new();
        let mut page_sizes = Vec::new();
        loop {
            let uri = match &cursor {
                Some(c) => format!("/api/v1/logs?limit=200&before={c}"),
                None => "/api/v1/logs?limit=200".to_string(),
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(&uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let parsed: LogsQueryResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed.total, parsed.logs.len());
            assert_eq!(parsed.total_matched, Some(650));
            page_sizes.push(parsed.logs.len());
            for item in &parsed.logs {
                assert!(
                    collected_traces.insert(item.trace_id.clone()),
                    "duplicate trace across cursor pages: {}",
                    item.trace_id
                );
            }
            if !parsed.has_more {
                assert!(parsed.next_cursor.is_none());
                break;
            }
            cursor = parsed.next_cursor;
            assert!(cursor.is_some());
        }
        assert_eq!(page_sizes, vec![200, 200, 200, 50]);
        assert_eq!(collected_traces.len(), 650);

        // 2. limit=500 works, limit=501 and malformed before cursors return 400
        let resp_500 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs?limit=500")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_500.status(), StatusCode::OK);

        for bad_uri in [
            "/api/v1/logs?limit=501",
            "/api/v1/logs?before=invalid-cursor",
            "/api/v1/logs?before=",
        ] {
            let bad_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(bad_uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                bad_resp.status(),
                StatusCode::BAD_REQUEST,
                "{bad_uri} must return 400"
            );
        }

        // 3. Paginated substring search across >500 matches + facets consistency
        let search_p1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs?q=burst&limit=400")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_p1.status(), StatusCode::OK);
        let p1_bytes = search_p1.into_body().collect().await.unwrap().to_bytes();
        let p1: LogsQueryResponse = serde_json::from_slice(&p1_bytes).unwrap();
        assert_eq!(p1.logs.len(), 400);
        assert!(p1.has_more);
        assert_eq!(p1.total_matched, Some(650));

        let c1 = p1.next_cursor.expect("search page 1 next_cursor");
        let search_p2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/logs?q=burst&limit=400&before={c1}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_p2.status(), StatusCode::OK);
        let p2_bytes = search_p2.into_body().collect().await.unwrap().to_bytes();
        let p2: LogsQueryResponse = serde_json::from_slice(&p2_bytes).unwrap();
        assert_eq!(p2.logs.len(), 250);
        assert!(!p2.has_more);

        let facets_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs/facets?q=burst")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(facets_resp.status(), StatusCode::OK);
        let facets_bytes = facets_resp.into_body().collect().await.unwrap().to_bytes();
        let facets: LogFacetsResponse = serde_json::from_slice(&facets_bytes).unwrap();
        assert_eq!(facets.total_count, 650);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_logs_u64_max_tiebreak_and_legacy_cold_parquet_null_dedup_pagination() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use std::collections::HashSet;
        use tempfile::tempdir;
        use tower::ServiceExt;

        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("hot.duckdb");
        let parquet_root = dir.path().join("parquet");
        let store =
            HotDuckDbStore::open(Some(&db_path), Some(&parquet_root)).expect("open disk store");

        // 1. Hot rows sharing identical (timestamp_unix_nano, line_no = 42) with u64::MAX high-bit dedup_hashes
        let hot_ts = 1_700_000_200_000_000_000i64;
        let expected_hashes = [u64::MAX, u64::MAX - 1, (i64::MAX as u64) + 5, 100u64];
        {
            let conn = store.lock_conn().expect("lock conn");
            for (idx, &dh) in expected_hashes.iter().enumerate() {
                conn.execute(
                    r#"
                    INSERT INTO otel_logs (
                        timestamp_unix_nano, trace_id, span_id, severity_number, severity_text,
                        service_name, node_id, body, attributes_json, job_id, stage_id,
                        line_no, stream, dedup_hash
                    ) VALUES (?1, ?2, ?3, 9, 'INFO', 'tiebreak-svc', 'node-a', ?4, '{}', NULL, NULL, 42, 1, ?5)
                    "#,
                    duckdb::params![
                        hot_ts,
                        format!("tr-u64-{idx}"),
                        format!("sp-u64-{idx}"),
                        format!("highbit tiebreak row {idx}"),
                        dh
                    ],
                )
                .expect("insert u64 tiebreak row");
            }
        }

        // 2. Legacy cold Parquet shard lacking dedup_hash / line_no / stream columns (all sharing ts & line_no = 0)
        let cold_dir = parquet_root
            .join("signal=logs")
            .join("year=2026")
            .join("month=01");
        std::fs::create_dir_all(&cold_dir).expect("create cold dir");
        let cold_file = cold_dir.join("legacy-no-dedup.parquet");
        let cold_ts = 1_699_000_000_000_000_000i64;
        {
            let conn = store.lock_conn().expect("lock conn");
            let escaped = cold_file.to_string_lossy().replace('\'', "''");
            conn.execute_batch(&format!(
                r#"
                COPY (
                    SELECT {cold_ts}::BIGINT AS timestamp_unix_nano,
                           'tr-cold-' || CAST(i AS VARCHAR) AS trace_id,
                           'sp-cold-' || CAST(i AS VARCHAR) AS span_id,
                           9::INTEGER AS severity_number,
                           'INFO'::VARCHAR AS severity_text,
                           'legacy-cold-svc'::VARCHAR AS service_name,
                           'node-a'::VARCHAR AS node_id,
                           'legacy cold log #' || CAST(i AS VARCHAR) AS body,
                           '{{"cold_attr":"cold-needle-' || CAST(i AS VARCHAR) || '"}}'::VARCHAR AS attributes_json,
                           NULL::VARCHAR AS job_id,
                           NULL::VARCHAR AS stage_id
                    FROM range(5) t(i)
                ) TO '{escaped}' (FORMAT PARQUET, COMPRESSION ZSTD);
                "#
            ))
            .expect("write legacy cold parquet");
            crate::storage::register_unified_views(&conn, Some(&parquet_root))
                .expect("refresh v_logs");
        }

        let app = build_console_api_router(store);

        // Page through all 9 logs (4 hot u64 tie-breaks + 5 cold NULL-dedup_hash rows) with limit=2
        let mut cursor: Option<String> = None;
        let mut seen_traces = Vec::new();
        let mut seen_hashes = Vec::new();
        loop {
            let uri = match &cursor {
                Some(c) => format!("/api/v1/logs?limit=2&before={c}"),
                None => "/api/v1/logs?limit=2".to_string(),
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(&uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let parsed: LogsQueryResponse = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(parsed.total_matched, Some(9));
            for item in &parsed.logs {
                seen_traces.push(item.trace_id.clone());
                seen_hashes.push(item.dedup_hash);
            }
            if !parsed.has_more {
                break;
            }
            cursor = parsed.next_cursor;
            assert!(cursor.is_some());
        }
        assert_eq!(seen_traces.len(), 9);
        let unique_traces: HashSet<&String> = seen_traces.iter().collect();
        assert_eq!(
            unique_traces.len(),
            9,
            "must not skip or duplicate rows: {seen_traces:?}"
        );
        assert_eq!(&seen_hashes[..4], &expected_hashes);
        assert!(
            seen_hashes[4..].iter().all(|&h| h != 0),
            "legacy cold Parquet rows must receive deterministic non-zero dedup_hash"
        );

        // Search inside attributes_json on cold Parquet rows
        let attr_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs?q=cold-needle-3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(attr_resp.status(), StatusCode::OK);
        let attr_bytes = attr_resp.into_body().collect().await.unwrap().to_bytes();
        let attr_parsed: LogsQueryResponse = serde_json::from_slice(&attr_bytes).unwrap();
        assert_eq!(attr_parsed.total, 1);
        assert_eq!(attr_parsed.logs[0].trace_id, "tr-cold-3");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_facets_logs_parity_redacted_service_merge_and_oracle_zero_facets() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use mu_observable_ipc::OtelLogEntry;
        use tower::ServiceExt;

        let _env = crate::server::sanitize::ScopedAliasEnv::acquire_cleared();
        std::env::set_var(
            "MU_OBSERVABLE_HUB_HOSTNAME_ALIASES",
            "raw-alpha:node-a,raw-beta:node-a",
        );

        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let base_ts = 1_700_000_300_000_000_000i64;
        store
            .insert_logs(&[
                OtelLogEntry {
                    timestamp_unix_nano: base_ts,
                    trace_id: "tr-p1".into(),
                    span_id: "sp-p1".into(),
                    severity_number: 9,
                    severity_text: "INFO".into(),
                    service_name: "svc.raw-alpha".into(),
                    node_id: "raw-alpha".into(),
                    body: "hello from alpha".into(),
                    attributes_json: "{}".into(),
                    job_id: None,
                    stage_id: None,
                },
                OtelLogEntry {
                    timestamp_unix_nano: base_ts + 1_000_000,
                    trace_id: "tr-p2".into(),
                    span_id: "sp-p2".into(),
                    severity_number: 17,
                    severity_text: "ERROR".into(),
                    service_name: "svc.raw-beta".into(),
                    node_id: "raw-beta".into(),
                    body: "secret ghp_facetoracle999".into(),
                    attributes_json: "{}".into(),
                    job_id: None,
                    stage_id: None,
                },
            ])
            .expect("insert 2 logs");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        rt.block_on(async move {
            let app = build_console_api_router(store);
            // 1. Services facet redacts and merges svc.raw-alpha + svc.raw-beta -> svc.node-a (count 2)
            let facets_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/logs/facets")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(facets_resp.status(), StatusCode::OK);
            let fb = facets_resp.into_body().collect().await.unwrap().to_bytes();
            let facets: LogFacetsResponse = serde_json::from_slice(&fb).unwrap();
            assert_eq!(facets.total_count, 2);
            assert_eq!(facets.services.len(), 1);
            assert_eq!(facets.services[0].name, "svc.node-a");
            assert_eq!(facets.services[0].count, 2);

            // 2. Public alias query matches both via /api/v1/logs and /api/v1/logs/facets
            let logs_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/logs?q=node-a")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(logs_resp.status(), StatusCode::OK);
            let lb = logs_resp.into_body().collect().await.unwrap().to_bytes();
            let logs_parsed: LogsQueryResponse = serde_json::from_slice(&lb).unwrap();
            assert_eq!(logs_parsed.total_matched, Some(2));

            let alias_facets = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/logs/facets?q=node-a")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(alias_facets.status(), StatusCode::OK);
            let afb = alias_facets.into_body().collect().await.unwrap().to_bytes();
            let af: LogFacetsResponse = serde_json::from_slice(&afb).unwrap();
            assert_eq!(af.total_count, 2);

            // 3. Oracle probes return 0 logs & 0 facets
            for oracle in ["raw-alpha", "ghp_facetoracle999"] {
                let r_logs = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(format!("/api/v1/logs?q={oracle}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let r_lb = r_logs.into_body().collect().await.unwrap().to_bytes();
                let r_lp: LogsQueryResponse = serde_json::from_slice(&r_lb).unwrap();
                assert_eq!(r_lp.total_matched, Some(0));
                assert!(r_lp.logs.is_empty());

                let r_fac = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(format!("/api/v1/logs/facets?q={oracle}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let r_fb = r_fac.into_body().collect().await.unwrap().to_bytes();
                let r_fp: LogFacetsResponse = serde_json::from_slice(&r_fb).unwrap();
                assert_eq!(r_fp.total_count, 0);
                assert!(r_fp.services.is_empty());
                assert!(r_fp.levels.is_empty());
                assert!(r_fp.histogram.is_empty());
            }
        });
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_logs_service_alias_group_500_line_pagination_and_facets_parity() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let base_ts = 1_700_000_400_000_000_000i64;
        {
            let conn = store.lock_conn().expect("lock conn");
            for i in 0..600i64 {
                let svc = if i % 2 == 0 {
                    "mu-registry"
                } else {
                    "muregist"
                };
                let (sev_no, sev_txt, body) = if i < 150 {
                    (17, "ERROR", format!("registry bundle failure #{i}"))
                } else {
                    (9, "INFO", format!("registry bundle upload #{i}"))
                };
                conn.execute(
                    r#"
                    INSERT INTO otel_logs (
                        timestamp_unix_nano, trace_id, span_id, severity_number, severity_text,
                        service_name, node_id, body, attributes_json, job_id, stage_id,
                        line_no, stream, dedup_hash
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'node-a', ?7, '{}', NULL, NULL, 1, 1, ?8)
                    "#,
                    duckdb::params![
                        base_ts + i * 1_000,
                        format!("tr-reg-{i}"),
                        format!("sp-reg-{i}"),
                        sev_no,
                        sev_txt,
                        svc,
                        body,
                        (i + 1) as u64,
                    ],
                )
                .expect("insert registry log");
            }
            for i in 0..250i64 {
                let (svc, body) = if i % 3 == 0 {
                    ("mu-ci-controller", format!("controller queue #{i}"))
                } else if i % 3 == 1 {
                    ("action-runner-controller", format!("controller queue #{i}"))
                } else {
                    ("mu-ci-worker", format!("worker noise #{i}"))
                };
                conn.execute(
                    r#"
                    INSERT INTO otel_logs (
                        timestamp_unix_nano, trace_id, span_id, severity_number, severity_text,
                        service_name, node_id, body, attributes_json, job_id, stage_id,
                        line_no, stream, dedup_hash
                    ) VALUES (?1, ?2, ?3, 9, 'INFO', ?4, 'worker-riscv64', ?5, '{}', NULL, NULL, 1, 1, ?6)
                    "#,
                    duckdb::params![
                        base_ts + (1_000 + i) * 1_000,
                        format!("tr-other-{i}"),
                        format!("sp-other-{i}"),
                        svc,
                        body,
                        (1_000 + i) as u64,
                    ],
                )
                .expect("insert noisy worker log");
            }
        }

        let app = build_console_api_router(store);

        // Page 1: GET /api/v1/logs?service=mu-registry&limit=500 returns 500 across mu-registry + muregist
        let p1_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs?service=mu-registry&limit=500")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p1_resp.status(), StatusCode::OK);
        let p1: LogsQueryResponse =
            serde_json::from_slice(&p1_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(p1.total_matched, Some(600));
        assert_eq!(p1.logs.len(), 500);
        assert!(p1.has_more);
        let cursor = p1.next_cursor.expect("page 1 next_cursor");

        // Page 2: remaining 100 rows
        let p2_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/v1/logs?service=mu-registry&limit=500&before={cursor}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p2_resp.status(), StatusCode::OK);
        let p2: LogsQueryResponse =
            serde_json::from_slice(&p2_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(p2.total_matched, Some(600));
        assert_eq!(p2.logs.len(), 100);
        assert!(!p2.has_more);

        // Combined alias + token + severity query and actionrunner-controller alias group
        let err_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs?service=mu-registry&severity=error&q=failure&limit=500")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err_resp.status(), StatusCode::OK);
        let err_parsed: LogsQueryResponse =
            serde_json::from_slice(&err_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(err_parsed.total_matched, Some(150));
        assert_eq!(err_parsed.logs.len(), 150);

        let ctrl_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs?service=actionrunner-controller&q=queue&limit=500")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ctrl_resp.status(), StatusCode::OK);
        let ctrl_parsed: LogsQueryResponse =
            serde_json::from_slice(&ctrl_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(ctrl_parsed.total_matched, Some(167));

        let facets_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs/facets?service=mu-registry")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(facets_resp.status(), StatusCode::OK);
        let facets: LogFacetsResponse =
            serde_json::from_slice(&facets_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(facets.total_count, 600);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_admin_compact_endpoint_auth_and_execution() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use mu_observable_ipc::OtelMetricEntry;
        use tempfile::tempdir;
        use tower::ServiceExt;

        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("admin-compact.duckdb");
        let parquet_root = dir.path().join("parquet");
        let store =
            HotDuckDbStore::open_exclusive(Some(&db_path), Some(&parquet_root)).expect("open db");

        let old_ts = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
            - 10 * 86_400 * 1_000_000_000;
        store
            .insert_metrics_batch(&[OtelMetricEntry {
                timestamp_unix_nano: old_ts,
                service_name: "mu-registry".into(),
                node_id: "node-a".into(),
                metric_name: "cpu_pct".into(),
                metric_unit: "pct".into(),
                value_f64: 12.5,
                arch: "x86_64".into(),
                cpu_cluster: None,
                vlen_bits: None,
                memlock_used_bytes: None,
                memlock_limit_bytes: None,
                trace_id: None,
                span_id: None,
                attributes_json: "{}".into(),
            }])
            .expect("insert old metric");

        let ingress = IngressEngine::new(store.clone(), "node-a".to_string());
        let verifier = MuAuthFolioVerifier::locked_down(None);
        verifier.set_service_token_for_test(Some("test-compact-op-token"));
        let verifier = Arc::new(verifier);
        let app = build_console_api_router_with_auth(store.clone(), ingress, verifier);

        // Unauthenticated POST fails closed with 401
        let unauth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/compact")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        // Malformed JSON and unknown fields fail closed with 400 Bad Request
        let bad_json_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/compact")
                    .header(header::AUTHORIZATION, "Bearer test-compact-op-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{bad"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_json_resp.status(), StatusCode::BAD_REQUEST);

        let unknown_field_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/compact")
                    .header(header::AUTHORIZATION, "Bearer test-compact-op-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"unknown":1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_field_resp.status(), StatusCode::BAD_REQUEST);

        // Authenticated operator bearer token triggers compaction and returns 200 OK
        let ok_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/compact")
                    .header(header::AUTHORIZATION, "Bearer test-compact-op-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let body = ok_resp.into_body().collect().await.unwrap().to_bytes();
        let report: crate::storage::CompactionReport = serde_json::from_slice(&body).unwrap();
        assert_eq!(report.exported_metrics, 1);
        assert_eq!(store.count_rows("otel_metrics").unwrap(), 0);
        assert_eq!(store.count_rows("v_metrics").unwrap(), 1);
    }
}
