// SPDX-License-Identifier: AGPL-3.0-only
//! Ingress Dynamic Reverse-Proxy & Edge Traffic Routing Engine (Traefik replacement).
//!
//! Provides dynamic prefix-based reverse-proxy routing, path prefix stripping, upstream health
//! monitoring, W3C request tracing (`traceparent` propagation and `OtelSpanEntry` emission directly
//! into DuckDB `HotDuckDbStore`), and TLS termination health telemetry.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use mu_observable_ipc::{OtelSpanEntry, TraceContext};
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};

use crate::error::MuObserveError;
use crate::storage::HotDuckDbStore;

/// Dynamic reverse-proxy route definition DTO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressRouteDto {
    pub route_id: String,
    pub path_prefix: String,
    pub upstream_url: String,
    pub service_name: String,
    pub strip_prefix: bool,
    pub auth_required: bool,
    pub request_count: u64,
    pub request_rate_rps: f64,
    pub error_rate_pct: f64,
    pub p95_latency_ms: f64,
}

/// Upstream target host and health telemetry DTO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressUpstreamDto {
    pub upstream_id: String,
    pub target_url: String,
    pub service_name: String,
    pub health_state: String, // "HEALTHY", "DEGRADED", "UNHEALTHY"
    pub latency_ms: f64,
    pub success_rate_pct: f64,
    pub active_connections: u32,
    pub last_check_ms: i64,
}

/// TLS termination and certificate health status DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsHealthDto {
    pub domain: String,
    pub certificate_issuer: String,
    pub valid_until_epoch_ms: i64,
    pub days_remaining: i32,
    pub alpn_protocols: Vec<String>,
    pub ocsp_stapling: bool,
    pub mutual_tls: bool,
}

/// Aggregate Ingress overview bundle DTO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressOverviewDto {
    pub routes: Vec<IngressRouteDto>,
    pub upstreams: Vec<IngressUpstreamDto>,
    pub tls_health: Option<TlsHealthDto>,
}

/// Internal state for an ingress route.
pub struct IngressRouteState {
    pub route_id: String,
    pub path_prefix: String,
    pub upstream_url: String,
    pub service_name: String,
    pub strip_prefix: bool,
    pub auth_required: bool,
    pub request_count: AtomicU64,
    pub error_count: AtomicU64,
    pub latency_samples: Mutex<VecDeque<f64>>,
    pub window_start_ms: AtomicI64,
    pub window_request_count: AtomicU64,
}

/// Internal state for an upstream destination.
pub struct IngressUpstreamState {
    pub upstream_id: String,
    pub target_url: String,
    pub service_name: String,
    pub health_state: Mutex<String>,
    pub latency_ms: Mutex<f64>,
    pub success_count: AtomicU64,
    pub total_probes: AtomicU64,
    pub active_connections: AtomicU32,
    pub last_check_ms: AtomicI64,
    pub consecutive_failures: AtomicU32,
}

/// Central Ingress Reverse-Proxy Engine.
pub struct IngressEngine {
    store: HotDuckDbStore,
    node_id: String,
    local_listen_addr: RwLock<String>,
    obs_upstream_overridden: AtomicBool,
    routes: RwLock<Vec<Arc<IngressRouteState>>>,
    upstreams: RwLock<HashMap<String, Arc<IngressUpstreamState>>>,
    tls_health: RwLock<Option<TlsHealthDto>>,
}

impl IngressEngine {
    /// Creates and initializes a new [`IngressEngine`] using `MU_OBSERVABLE_HUB_MCP_HTTP_ADDR`
    /// (falling back to `MU_OBSERVABLE_MCP_HTTP_ADDR` / `MUOBSERVE_MCP_HTTP_ADDR`, defaulting to
    /// `127.0.0.1:9480`) as the local hub listener address for self-proxy guards.
    pub fn new(store: HotDuckDbStore, node_id: String) -> Arc<Self> {
        let listen_addr = crate::config::non_empty_env_first(&[
            "MU_OBSERVABLE_HUB_MCP_HTTP_ADDR",
            "MU_OBSERVABLE_MCP_HTTP_ADDR",
            "MUOBSERVE_MCP_HTTP_ADDR",
        ])
        .unwrap_or_else(|| "127.0.0.1:9480".into());
        Self::new_with_listen_addr(store, node_id, listen_addr)
    }

    /// Creates and initializes a new [`IngressEngine`] with an explicit local hub listener
    /// address (`host:port`) used to prevent self-referential proxying loops.
    pub fn new_with_listen_addr(
        store: HotDuckDbStore,
        node_id: String,
        listen_addr: impl Into<String>,
    ) -> Arc<Self> {
        let engine = Arc::new(Self {
            store,
            node_id,
            local_listen_addr: RwLock::new(listen_addr.into()),
            obs_upstream_overridden: AtomicBool::new(false),
            routes: RwLock::new(Vec::new()),
            upstreams: RwLock::new(HashMap::new()),
            tls_health: RwLock::new(None),
        });

        engine.register_default_routes_sync();
        engine
    }

    /// Updates the local hub listener address (`host:port`) used by the self-proxy guard.
    pub fn set_local_listen_addr(&self, listen_addr: impl Into<String>) {
        let mut guard = self.local_listen_addr.write().unwrap();
        *guard = listen_addr.into();
    }

    /// Returns the canonical default ingress route definitions using process environment variables.
    pub fn default_routes() -> Vec<(&'static str, &'static str, String, &'static str, bool, bool)> {
        Self::default_routes_with_lookup(|k| std::env::var(k).ok())
    }

    /// Pure lookup variant of [`Self::default_routes`] for deterministic, Miri-safe unit testing.
    pub fn default_routes_with_lookup(
        mut lookup: impl FnMut(&str) -> Option<String>,
    ) -> Vec<(&'static str, &'static str, String, &'static str, bool, bool)> {
        let ci_base = crate::config::non_empty_env_first_with_lookup(
            &[
                "MU_CI_CONTROLLER_URL",
                "MUCI_CONTROLLER_URL",
                "ACTIONRUNNER_CONTROLLER_URL",
            ],
            &mut lookup,
        )
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
        let ci_upstream = if ci_base.ends_with("/api") || ci_base.ends_with("/api/") {
            if ci_base.ends_with('/') {
                ci_base
            } else {
                format!("{ci_base}/")
            }
        } else {
            let trimmed = ci_base.trim_end_matches('/');
            format!("{trimmed}/api/")
        };

        let reg_base_raw = crate::config::non_empty_env_first_with_lookup(
            &[
                "MU_REGISTRY_URL",
                "MUREGIST_URL",
                "MU_OBSERVABLE_HUB_REGISTRY_URL",
            ],
            &mut lookup,
        )
        .unwrap_or_else(|| "http://127.0.0.1:8443".to_string());
        let reg_base = reg_base_raw.trim_end_matches('/');
        let reg_base = reg_base
            .strip_suffix("/api")
            .unwrap_or(reg_base)
            .trim_end_matches('/');
        let reg_upstream = format!("{reg_base}/api/");
        let reg_v1_upstream = format!("{reg_base}/api/v1/registry/");

        let mut routes = vec![
            (
                "route-reg",
                "/api/reg/",
                reg_upstream,
                "muregist",
                true,
                false,
            ),
            (
                "route-ci",
                "/api/ci/",
                ci_upstream,
                "actionrunner-controller",
                true,
                false,
            ),
            (
                "route-cd",
                "/api/cd/",
                "http://127.0.0.1:8444/api/cd/".to_string(),
                "muconde-controller",
                true,
                false,
            ),
            (
                "route-obs",
                "/api/obs/",
                "http://127.0.0.1:9480/api/".to_string(),
                "muobserve",
                true,
                false,
            ),
            (
                "route-reg-v1",
                "/api/v1/registry/",
                reg_v1_upstream,
                "muregist",
                true,
                false,
            ),
        ];

        if let Some(mr_upstream) = crate::config::non_empty_env_first_with_lookup(
            &["MU_MODEL_RUNNER_URL", "JERO_MANAGER_URL"],
            &mut lookup,
        ) {
            routes.push((
                "route-mr",
                "/api/mr/",
                mr_upstream,
                "jero-manager",
                true,
                false,
            ));
        }

        if let Some(auth_upstream) = crate::config::non_empty_env_first_with_lookup(
            &["MU_AUTH_PROBE_URL", "MU_OBSERVABLE_HUB_AUTH_PROBE_URL"],
            &mut lookup,
        ) {
            routes.push((
                "route-auth",
                "/api/auth/",
                auth_upstream,
                "mu-auth",
                true,
                false,
            ));
        }

        routes
    }

    fn register_default_routes_sync(&self) {
        let defaults = Self::default_routes();
        let (_, _, self_port, _) = {
            let local_addr = self.local_listen_addr.read().unwrap();
            parse_host_port(&local_addr)
        };

        let mut r_guard = self.routes.write().unwrap();
        let mut u_guard = self.upstreams.write().unwrap();

        for (r_id, prefix, default_upstream_url, svc, strip, auth) in defaults {
            let upstream_url = if r_id == "route-obs" && self_port != 9480 {
                format!("http://127.0.0.1:{self_port}/api/")
            } else {
                default_upstream_url
            };
            r_guard.push(Arc::new(IngressRouteState {
                route_id: r_id.into(),
                path_prefix: prefix.into(),
                upstream_url: upstream_url.clone(),
                service_name: svc.into(),
                strip_prefix: strip,
                auth_required: auth,
                request_count: AtomicU64::new(0),
                error_count: AtomicU64::new(0),
                latency_samples: Mutex::new(VecDeque::with_capacity(500)),
                window_start_ms: AtomicI64::new(chrono::Utc::now().timestamp_millis()),
                window_request_count: AtomicU64::new(0),
            }));

            let u_id = format!("upstream-{}", svc);
            u_guard.entry(u_id.clone()).or_insert_with(|| {
                Arc::new(IngressUpstreamState {
                    upstream_id: u_id,
                    target_url: upstream_url,
                    service_name: svc.into(),
                    health_state: Mutex::new("HEALTHY".into()),
                    latency_ms: Mutex::new(0.0),
                    success_count: AtomicU64::new(0),
                    total_probes: AtomicU64::new(0),
                    active_connections: AtomicU32::new(0),
                    last_check_ms: AtomicI64::new(chrono::Utc::now().timestamp_millis()),
                    consecutive_failures: AtomicU32::new(0),
                })
            });
        }
    }

    /// Dynamically registers or replaces an ingress route and its upstream target.
    pub fn add_route(
        &self,
        route_id: &str,
        path_prefix: &str,
        upstream_url: &str,
        service_name: &str,
        strip_prefix: bool,
        auth_required: bool,
    ) {
        if route_id == "route-obs" {
            self.obs_upstream_overridden.store(true, Ordering::Release);
        }
        let mut r_guard = self.routes.write().unwrap();
        let mut u_guard = self.upstreams.write().unwrap();

        r_guard.retain(|r| r.route_id != route_id);
        r_guard.push(Arc::new(IngressRouteState {
            route_id: route_id.into(),
            path_prefix: path_prefix.into(),
            upstream_url: upstream_url.into(),
            service_name: service_name.into(),
            strip_prefix,
            auth_required,
            request_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            latency_samples: Mutex::new(VecDeque::with_capacity(500)),
            window_start_ms: AtomicI64::new(chrono::Utc::now().timestamp_millis()),
            window_request_count: AtomicU64::new(0),
        }));

        let u_id = format!("upstream-{}", service_name);
        u_guard.insert(
            u_id.clone(),
            Arc::new(IngressUpstreamState {
                upstream_id: u_id,
                target_url: upstream_url.into(),
                service_name: service_name.into(),
                health_state: Mutex::new("HEALTHY".into()),
                latency_ms: Mutex::new(0.0),
                success_count: AtomicU64::new(0),
                total_probes: AtomicU64::new(0),
                active_connections: AtomicU32::new(0),
                last_check_ms: AtomicI64::new(chrono::Utc::now().timestamp_millis()),
                consecutive_failures: AtomicU32::new(0),
            }),
        );
    }

    /// Matches a request path against registered ingress routes using segment-boundary
    /// longest prefix matching (`norm == path` or next character is `'/'`).
    pub async fn match_route(&self, path: &str) -> Option<Arc<IngressRouteState>> {
        let routes = self.routes.read().unwrap();
        routes
            .iter()
            .filter(|r| {
                let norm = r.path_prefix.trim_end_matches('/');
                if norm.is_empty() {
                    path.starts_with('/')
                } else {
                    path == norm
                        || path
                            .strip_prefix(norm)
                            .is_some_and(|rest| rest.starts_with('/'))
                }
            })
            .max_by_key(|r| {
                (
                    r.path_prefix.trim_end_matches('/').len(),
                    r.path_prefix.len(),
                )
            })
            .cloned()
    }

    /// Returns all registered ingress routes as DTOs.
    pub async fn get_route_dtos(&self) -> Vec<IngressRouteDto> {
        let routes = self.routes.read().unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut out = Vec::with_capacity(routes.len());

        for r in routes.iter() {
            let req_count = r.request_count.load(Ordering::Relaxed);
            let err_count = r.error_count.load(Ordering::Relaxed);
            let err_pct = if req_count > 0 {
                (err_count as f64 * 100.0) / (req_count as f64)
            } else {
                0.0
            };

            let win_start = r.window_start_ms.load(Ordering::Relaxed);
            let elapsed_sec = ((now_ms - win_start).max(1000) as f64) / 1000.0;
            let win_reqs = r.window_request_count.load(Ordering::Relaxed);
            let rps = (win_reqs as f64) / elapsed_sec;

            let samples_guard = r.latency_samples.lock().unwrap();
            let p95 = if samples_guard.is_empty() {
                0.0
            } else {
                let mut sorted: Vec<f64> = samples_guard.iter().copied().collect();
                sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let idx = (((sorted.len() as f64) * 0.95).ceil() as usize).saturating_sub(1);
                sorted[idx.min(sorted.len() - 1)]
            };

            out.push(IngressRouteDto {
                route_id: r.route_id.clone(),
                path_prefix: r.path_prefix.clone(),
                upstream_url: r.upstream_url.clone(),
                service_name: r.service_name.clone(),
                strip_prefix: r.strip_prefix,
                auth_required: r.auth_required,
                request_count: req_count,
                request_rate_rps: (rps * 10.0).round() / 10.0,
                error_rate_pct: (err_pct * 10.0).round() / 10.0,
                p95_latency_ms: (p95 * 10.0).round() / 10.0,
            });
        }

        out
    }

    /// Returns all registered upstreams as DTOs.
    pub async fn get_upstream_dtos(&self) -> Vec<IngressUpstreamDto> {
        let upstreams = self.upstreams.read().unwrap();
        let mut out = Vec::with_capacity(upstreams.len());

        for u in upstreams.values() {
            let total = u.total_probes.load(Ordering::Relaxed);
            let success = u.success_count.load(Ordering::Relaxed);
            let rate = if total > 0 {
                (success as f64 * 100.0) / (total as f64)
            } else {
                100.0
            };

            let health = u.health_state.lock().unwrap().clone();
            let lat = *u.latency_ms.lock().unwrap();

            out.push(IngressUpstreamDto {
                upstream_id: u.upstream_id.clone(),
                target_url: u.target_url.clone(),
                service_name: u.service_name.clone(),
                health_state: health,
                latency_ms: (lat * 10.0).round() / 10.0,
                success_rate_pct: (rate * 10.0).round() / 10.0,
                active_connections: u.active_connections.load(Ordering::Relaxed),
                last_check_ms: u.last_check_ms.load(Ordering::Relaxed),
            });
        }

        out.sort_by(|a, b| a.upstream_id.cmp(&b.upstream_id));
        out
    }

    /// Returns aggregate overview DTO for muConsole.
    pub async fn get_overview_dto(&self) -> IngressOverviewDto {
        let routes = self.get_route_dtos().await;
        let upstreams = self.get_upstream_dtos().await;
        let tls_health = self.tls_health.read().unwrap().clone();

        IngressOverviewDto {
            routes,
            upstreams,
            tls_health,
        }
    }

    /// Updates the configured TLS termination health telemetry.
    pub async fn set_tls_health(&self, tls: TlsHealthDto) {
        let mut guard = self.tls_health.write().unwrap();
        *guard = Some(tls);
    }

    async fn get_or_create_upstream(
        &self,
        upstream_url: &str,
        service_name: &str,
    ) -> Arc<IngressUpstreamState> {
        let mut upstreams = self.upstreams.write().unwrap();
        let u_id = format!("upstream-{}", service_name);
        upstreams
            .entry(u_id.clone())
            .or_insert_with(|| {
                Arc::new(IngressUpstreamState {
                    upstream_id: u_id,
                    target_url: upstream_url.to_string(),
                    service_name: service_name.to_string(),
                    health_state: Mutex::new("HEALTHY".into()),
                    latency_ms: Mutex::new(0.0),
                    success_count: AtomicU64::new(0),
                    total_probes: AtomicU64::new(0),
                    active_connections: AtomicU32::new(0),
                    last_check_ms: AtomicI64::new(chrono::Utc::now().timestamp_millis()),
                    consecutive_failures: AtomicU32::new(0),
                })
            })
            .clone()
    }

    /// Reverse-proxies an HTTP request, recording W3C trace spans into DuckDB.
    pub async fn proxy_request(
        &self,
        req: axum::extract::Request,
    ) -> Result<axum::response::Response, MuObserveError> {
        let start_time_unix_nano = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let path = req.uri().path().to_string();
        let method = req.method().clone();

        // 1. Loop detection gate: abort if recursive proxy header detected
        if req.headers().contains_key("x-ingress-loop") {
            return Ok(axum::response::Response::builder()
                .status(axum::http::StatusCode::LOOP_DETECTED)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    "{\"error\":\"Loop Detected: recursive ingress proxying detected\",\"status\":508}",
                ))
                .unwrap_or_default());
        }

        let route = match self.match_route(&path).await {
            Some(r) => r,
            None => {
                return Ok(axum::response::Response::builder()
                    .status(axum::http::StatusCode::NOT_FOUND)
                    .body(axum::body::Body::from(format!(
                        "No ingress route matches '{path}'"
                    )))
                    .unwrap_or_default());
            }
        };

        // 1b. Self-proxy guard: unmounted local paths (such as /api/obs/*) must return 404
        // rather than forwarding to the hub's own local listener and triggering 508 + ERROR spans.
        if self.is_self_referential_route(&route) {
            return Ok(axum::response::Response::builder()
                .status(axum::http::StatusCode::NOT_FOUND)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .header(axum::http::header::CACHE_CONTROL, "no-store")
                .body(axum::body::Body::from(
                    serde_json::json!({
                        "error": format!("No route handler matches '{path}'"),
                        "status": 404
                    })
                    .to_string(),
                ))
                .unwrap_or_default());
        }

        // 2. Authentication gate: fail-closed mu-auth edge proxy / constant-time Bearer validation
        if route.auth_required {
            let auth_header = req
                .headers()
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok());
            let presented_token = auth_header
                .and_then(|val| {
                    val.strip_prefix("Bearer ")
                        .or_else(|| val.strip_prefix("bearer "))
                })
                .map(str::trim);

            let expected_token = crate::config::resolve_secret_env_pairs(&[
                (
                    "MU_OBSERVABLE_HUB_BEARER_TOKEN",
                    "MU_OBSERVABLE_HUB_BEARER_TOKEN_FILE",
                ),
                (
                    "MU_OBSERVABLE_BEARER_TOKEN",
                    "MU_OBSERVABLE_BEARER_TOKEN_FILE",
                ),
                ("MUOBSERVE_BEARER_TOKEN", "MUOBSERVE_BEARER_TOKEN_FILE"),
            ])
            .or_else(|| {
                crate::config::resolve_secret_env_pairs(&[
                    (
                        "MU_OBSERVABLE_HUB_OPERATOR_TOKEN",
                        "MU_OBSERVABLE_HUB_OPERATOR_TOKEN_FILE",
                    ),
                    (
                        "MU_OBSERVABLE_OPERATOR_TOKEN",
                        "MU_OBSERVABLE_OPERATOR_TOKEN_FILE",
                    ),
                    ("MUOBSERVE_OPERATOR_TOKEN", "MUOBSERVE_OPERATOR_TOKEN_FILE"),
                ])
            })
            .or_else(|| {
                crate::config::resolve_secret_env_pairs(&[
                    (
                        "MU_OBSERVABLE_HUB_INGRESS_ADMIN_TOKEN",
                        "MU_OBSERVABLE_HUB_INGRESS_ADMIN_TOKEN_FILE",
                    ),
                    (
                        "MU_OBSERVABLE_INGRESS_ADMIN_TOKEN",
                        "MU_OBSERVABLE_INGRESS_ADMIN_TOKEN_FILE",
                    ),
                    (
                        "MUOBSERVE_INGRESS_ADMIN_TOKEN",
                        "MUOBSERVE_INGRESS_ADMIN_TOKEN_FILE",
                    ),
                ])
            })
            .or_else(|| {
                crate::config::resolve_secret_env_pairs(&[
                    (
                        "MU_CD_CONTROLLER_API_TOKEN",
                        "MU_CD_CONTROLLER_API_TOKEN_FILE",
                    ),
                    ("MU_CD_API_TOKEN", "MU_CD_API_TOKEN_FILE"),
                    ("MUCONDE_CD_API_TOKEN", "MUCONDE_CD_API_TOKEN_FILE"),
                ])
            });

            let bearer_authenticated = match (presented_token, expected_token) {
                (Some(presented), Some(expected)) if !presented.is_empty() => {
                    mu_auth::constant_time_str_eq(presented, &expected)
                }
                _ => false,
            };

            let edge_authenticated = if !bearer_authenticated && auth_header.is_none() {
                let proxy_secret = crate::config::resolve_secret_env_pairs(&[
                    (
                        "MU_OBSERVABLE_HUB_PROXY_SECRET",
                        "MU_OBSERVABLE_HUB_PROXY_SECRET_FILE",
                    ),
                    (
                        "MU_OBSERVABLE_PROXY_SECRET",
                        "MU_OBSERVABLE_PROXY_SECRET_FILE",
                    ),
                    ("MUOBSERVE_PROXY_SECRET", "MUOBSERVE_PROXY_SECRET_FILE"),
                ]);
                if let Ok(cfg) = mu_auth::EdgeAuthConfig::with_secret_and_loopback(
                    proxy_secret.as_deref(),
                    false,
                ) {
                    let adapter = mu_auth::GithubEdgeAuthAdapter::new(cfg);
                    let pairs: Vec<(&str, &str)> = req
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)))
                        .collect();
                    adapter.require_authenticated_headers(&pairs, None).is_ok()
                } else {
                    false
                }
            } else {
                false
            };

            if !bearer_authenticated && !edge_authenticated {
                return Ok(axum::response::Response::builder()
                    .status(axum::http::StatusCode::UNAUTHORIZED)
                    .header(
                        axum::http::header::WWW_AUTHENTICATE,
                        "Bearer realm=\"mu-ingress\"",
                    )
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        "{\"error\":\"Unauthorized: valid mu-auth session or Bearer credential required\",\"status\":401}",
                    ))
                    .unwrap_or_default());
            }
        }

        // 3. Extract incoming W3C traceparent or derive root
        let incoming_parent = req
            .headers()
            .get("traceparent")
            .and_then(|h| h.to_str().ok())
            .and_then(|val| TraceContext::parse_traceparent(val).ok());

        let server_ctx = match incoming_parent {
            Some(ctx) => ctx.next_deterministic_child(1),
            None => {
                TraceContext::from_seed(start_time_unix_nano as u64, 0x517c_c1b7_2722_0a95, 1, true)
            }
        };
        let upstream_child_ctx = server_ctx.next_deterministic_child(2);

        // 4. Path rewriting with base path preservation
        let (is_https, host, port, base_path) = parse_host_port(&route.upstream_url);
        let target_path = if route.strip_prefix {
            let norm_prefix = route.path_prefix.trim_end_matches('/');
            let stripped = if norm_prefix.is_empty() {
                path.as_str()
            } else {
                path.strip_prefix(norm_prefix).unwrap_or(&path)
            };
            let clean_subpath = stripped.strip_prefix('/').unwrap_or(stripped);
            if base_path.is_empty() || base_path == "/" {
                format!("/{clean_subpath}")
            } else {
                let clean_base = base_path.trim_end_matches('/');
                if clean_subpath.is_empty() {
                    if base_path.ends_with('/') {
                        format!("{clean_base}/")
                    } else {
                        clean_base.to_string()
                    }
                } else {
                    format!("{clean_base}/{clean_subpath}")
                }
            }
        } else if base_path.is_empty() || base_path == "/" {
            if path.starts_with('/') {
                path.clone()
            } else {
                format!("/{path}")
            }
        } else {
            let clean_base = base_path.trim_end_matches('/');
            let clean_path = path.strip_prefix('/').unwrap_or(&path);
            if path.starts_with(clean_base) {
                path.clone()
            } else {
                format!("{clean_base}/{clean_path}")
            }
        };

        let target_uri = match req.uri().query() {
            Some(q) => format!("{target_path}?{q}"),
            None => target_path,
        };

        // 5. Forward request with active connection tracking
        let upstream = self
            .get_or_create_upstream(&route.upstream_url, &route.service_name)
            .await;
        upstream.active_connections.fetch_add(1, Ordering::SeqCst);

        let resp_result =
            forward_http(is_https, host, port, &target_uri, req, &upstream_child_ctx).await;
        upstream.active_connections.fetch_sub(1, Ordering::SeqCst);

        let end_time_unix_nano = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let duration_ns = (end_time_unix_nano - start_time_unix_nano).max(0) as u64;

        let (status_code, status_msg, resp) = match resp_result {
            Ok(r) => (r.status().as_u16(), None, r),
            Err(e) => {
                let (status, body_msg) = if e.contains("exceeds 16MB limit") {
                    (
                        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                        format!("Payload Too Large: {e}"),
                    )
                } else {
                    (
                        axum::http::StatusCode::BAD_GATEWAY,
                        format!("Bad Gateway: Ingress error: {e}"),
                    )
                };
                (
                    status.as_u16(),
                    Some(format!("Upstream error: {e}")),
                    axum::response::Response::builder()
                        .status(status)
                        .body(axum::body::Body::from(body_msg))
                        .unwrap_or_default(),
                )
            }
        };

        // Record OtelSpanEntry directly into HotDuckDbStore
        let span = OtelSpanEntry {
            trace_id: server_ctx.trace_id_hex(),
            span_id: server_ctx.span_id_hex(),
            parent_span_id: incoming_parent.map(|c| c.span_id_hex()),
            service_name: "mu-ingress".to_string(),
            node_id: self.node_id.clone(),
            span_name: format!("{} {}", method, path),
            span_kind: "SERVER".to_string(),
            start_time_unix_nano,
            end_time_unix_nano,
            duration_ns,
            status_code: if status_code >= 500 {
                "ERROR".to_string()
            } else {
                "OK".to_string()
            },
            status_message: status_msg,
            attributes_json: serde_json::json!({
                "http.method": method.as_str(),
                "http.target": path,
                "http.status_code": status_code,
                "upstream.url": route.upstream_url,
                "upstream.service": route.service_name,
                "ingress.route_id": route.route_id,
            })
            .to_string(),
        };

        let _ = self.store.insert_spans_batch(&[span]);

        // Update route metrics
        route.request_count.fetch_add(1, Ordering::Relaxed);
        route.window_request_count.fetch_add(1, Ordering::Relaxed);
        if status_code >= 500 {
            route.error_count.fetch_add(1, Ordering::Relaxed);
        }
        let latency_ms = (duration_ns as f64) / 1_000_000.0;
        let mut samples = route.latency_samples.lock().unwrap();
        if samples.len() >= 500 {
            samples.pop_front();
        }
        samples.push_back(latency_ms);

        Ok(resp)
    }

    fn is_self_referential_route(&self, route: &IngressRouteState) -> bool {
        if route.route_id == "route-obs" && !self.obs_upstream_overridden.load(Ordering::Acquire) {
            return true;
        }
        let local_addr = self.local_listen_addr.read().unwrap().clone();
        let (_, self_host, self_port, _) = parse_host_port(&local_addr);
        let (is_https, target_host, target_port, _) = parse_host_port(&route.upstream_url);
        !is_https && target_port == self_port && is_local_or_matching_host(&target_host, &self_host)
    }
}

fn is_loopback_or_unspecified_host(host: &str) -> bool {
    let norm = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "::"
    ) {
        return true;
    }
    norm.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn is_local_or_matching_host(target_host: &str, self_host: &str) -> bool {
    let target_norm = target_host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    let self_norm = self_host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if target_norm == self_norm {
        return true;
    }
    is_loopback_or_unspecified_host(&target_norm) && is_loopback_or_unspecified_host(&self_norm)
}

/// Active background probe runner monitoring upstream targets.
pub struct UpstreamHealthChecker;

impl UpstreamHealthChecker {
    /// Spawns a background task monitoring upstreams on `interval` with default probe timeout.
    pub fn spawn(engine: Arc<IngressEngine>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let default_timeout = if interval < Duration::from_secs(1) {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(2)
        };
        let probe_timeout = crate::config::non_empty_env_first(&[
            "MU_OBSERVABLE_HUB_UPSTREAM_PROBE_TIMEOUT_MS",
            "MU_OBSERVABLE_UPSTREAM_PROBE_TIMEOUT_MS",
            "MUOBSERVE_UPSTREAM_PROBE_TIMEOUT_MS",
        ])
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(default_timeout);
        Self::spawn_with_timeout(engine, interval, probe_timeout)
    }

    /// Spawns a background task monitoring upstreams on `interval` with explicit `probe_timeout`.
    pub fn spawn_with_timeout(
        engine: Arc<IngressEngine>,
        interval: Duration,
        probe_timeout: Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let upstreams: Vec<Arc<IngressUpstreamState>> = {
                    let map = engine.upstreams.read().unwrap();
                    map.values().cloned().collect()
                };

                let tls_connector = build_ingress_tls_connector().ok();
                let probe_futures = upstreams.into_iter().map(|up| {
                    let connector = tls_connector.clone();
                    async move {
                        let start = std::time::Instant::now();
                        let success = probe_upstream_target(
                            &up.target_url,
                            &up.service_name,
                            probe_timeout,
                            connector.as_ref(),
                        )
                        .await;

                        let latency_ms = start.elapsed().as_secs_f64() * 1000.0;

                        let mut lat_guard = up.latency_ms.lock().unwrap();
                        *lat_guard = (*lat_guard * 0.7) + (latency_ms * 0.3); // EMA

                        up.total_probes.fetch_add(1, Ordering::Relaxed);
                        let mut health = up.health_state.lock().unwrap();

                        if success {
                            up.success_count.fetch_add(1, Ordering::Relaxed);
                            up.consecutive_failures.store(0, Ordering::Relaxed);
                            *health = if *lat_guard > 500.0 {
                                "DEGRADED".into()
                            } else {
                                "HEALTHY".into()
                            };
                        } else {
                            let fails = up.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
                            *health = if fails >= 3 {
                                "UNHEALTHY".into()
                            } else {
                                "DEGRADED".into()
                            };
                        }
                        up.last_check_ms
                            .store(chrono::Utc::now().timestamp_millis(), Ordering::Relaxed);
                    }
                });

                futures_util::future::join_all(probe_futures).await;
            }
        })
    }
}

fn parse_host_port(target_url: &str) -> (bool, String, u16, String) {
    let is_https = target_url.starts_with("https://");
    let trimmed = target_url
        .strip_prefix("https://")
        .or_else(|| target_url.strip_prefix("http://"))
        .unwrap_or(target_url);

    let slash_pos = trimmed.find('/');
    let (authority, base_path) = match slash_pos {
        Some(pos) => (&trimmed[..pos], &trimmed[pos..]),
        None => (trimmed, ""),
    };

    let authority = match authority.rfind('@') {
        Some(pos) => &authority[pos + 1..],
        None => authority,
    };

    let default_port = if is_https { 443 } else { 80 };

    let (host, port) = if authority.starts_with('[') {
        if let Some(close_idx) = authority.find(']') {
            let h = &authority[1..close_idx];
            let remainder = &authority[close_idx + 1..];
            let p = if let Some(port_str) = remainder.strip_prefix(':') {
                port_str.parse::<u16>().unwrap_or(default_port)
            } else {
                default_port
            };
            (h.to_string(), p)
        } else {
            let clean = authority.trim_matches(|c| c == '[' || c == ']');
            (clean.to_string(), default_port)
        }
    } else {
        let mut parts = authority.split(':');
        let h = parts.next().unwrap_or("127.0.0.1").to_string();
        let p = parts
            .next()
            .and_then(|part| part.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h, p)
    };

    let host = if host.is_empty() {
        "127.0.0.1".to_string()
    } else {
        host
    };

    (is_https, host, port, base_path.to_string())
}

fn resolve_probe_path(target_url: &str, service_name: &str) -> String {
    let (_, _, _, base_path) = parse_host_port(target_url);
    let trimmed = base_path.trim_end_matches('/');
    if matches!(
        trimmed,
        "" | "/api" | "/api/cd" | "/api/mr" | "/api/auth" | "/api/v1/registry"
    ) {
        if service_name.eq_ignore_ascii_case("jero-manager") {
            "/v1/models".to_string()
        } else {
            "/health".to_string()
        }
    } else {
        base_path
    }
}

fn is_healthy_probe_status_line(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let line = text.lines().next().unwrap_or("").trim();
    let mut parts = line.split_whitespace();
    let Some(version) = parts.next() else {
        return false;
    };
    if !version.starts_with("HTTP/") {
        return false;
    }
    let Some(code_str) = parts.next() else {
        return false;
    };
    let Ok(code) = code_str.parse::<u16>() else {
        return false;
    };
    (200..400).contains(&code) || code == 401 || code == 403
}

async fn probe_upstream_target(
    target_url: &str,
    service_name: &str,
    probe_timeout: Duration,
    tls_connector: Option<&tokio_rustls::TlsConnector>,
) -> bool {
    let (is_https, host, port, _) = parse_host_port(target_url);
    let probe_path = resolve_probe_path(target_url, service_name);
    let fut = async move {
        let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
            .await
            .ok()?;
        if !is_https {
            return Some(());
        }
        let connector = tls_connector?;
        let host_hdr = format!("{host}:{port}");
        let server_name = rustls::pki_types::ServerName::try_from(host).ok()?;
        let mut tls_stream = connector.connect(server_name, tcp).await.ok()?;
        // Send a lightweight HTTP/1.1 GET so TLS 1.3 post-handshake client-cert alerts
        // are surfaced rather than masked by closing immediately after connect().
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let req =
            format!("GET {probe_path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
        if tls_stream.write_all(req.as_bytes()).await.is_err() {
            return None;
        }
        let _ = tls_stream.flush().await;
        let mut buf = [0u8; 128];
        let mut filled = 0usize;
        while filled < buf.len() {
            match tls_stream.read(&mut buf[filled..]).await {
                Ok(0) => break,
                Ok(n) => {
                    filled += n;
                    if buf[..filled].contains(&b'\n') {
                        break;
                    }
                }
                Err(_) => return None,
            }
        }
        is_healthy_probe_status_line(&buf[..filled]).then_some(())
    };
    tokio::time::timeout(probe_timeout, fut)
        .await
        .ok()
        .flatten()
        .is_some()
}

#[derive(Debug, PartialEq, Eq)]
struct IngressTlsPaths {
    ca_path: Option<std::path::PathBuf>,
    client_cert_path: Option<std::path::PathBuf>,
    client_key_path: Option<std::path::PathBuf>,
}

fn resolve_ingress_tls_paths_with_lookup(
    mut lookup: impl FnMut(&[&str]) -> Option<String>,
    mut fallback_exists: impl FnMut(
        &[&std::path::Path],
        &[&std::path::Path],
    ) -> Option<std::path::PathBuf>,
    path_exists: impl Fn(&std::path::Path) -> bool,
) -> Result<IngressTlsPaths, String> {
    let ca_path = lookup(&[
        "MU_OBSERVABLE_HUB_MTLS_CA",
        "MU_OBSERVABLE_HUB_CA_CERT",
        "MU_OBSERVABLE_HUB_TLS_CA",
        "MU_OBSERVABLE_CA_CERT",
        "MUOBSERVE_CA_CERT",
        "MUOBSERVE_TLS_CA",
    ])
    .map(std::path::PathBuf::from)
    .or_else(|| {
        fallback_exists(
            &[std::path::Path::new(crate::config::CANONICAL_CA_CERT_PATH)],
            &[std::path::Path::new(crate::config::LEGACY_CA_CERT_PATH)],
        )
    });

    let env_client_cert = lookup(&[
        "MU_OBSERVABLE_HUB_MTLS_CERT",
        "MU_OBSERVABLE_HUB_TLS_CLIENT_CERT",
        "MU_OBSERVABLE_TLS_CLIENT_CERT",
        "MUOBSERVE_TLS_CLIENT_CERT",
        "MU_OBSERVABLE_HUB_CLIENT_CERT",
        "MU_OBSERVABLE_CLIENT_CERT",
        "MUOBSERVE_CLIENT_CERT",
    ]);
    let env_client_key = lookup(&[
        "MU_OBSERVABLE_HUB_MTLS_KEY",
        "MU_OBSERVABLE_HUB_TLS_CLIENT_KEY",
        "MU_OBSERVABLE_TLS_CLIENT_KEY",
        "MUOBSERVE_TLS_CLIENT_KEY",
        "MU_OBSERVABLE_HUB_CLIENT_KEY",
        "MU_OBSERVABLE_CLIENT_KEY",
        "MUOBSERVE_CLIENT_KEY",
    ]);

    let (client_cert_path, client_key_path) = match (env_client_cert, env_client_key) {
        (Some(c), Some(k)) => (
            Some(std::path::PathBuf::from(c)),
            Some(std::path::PathBuf::from(k)),
        ),
        (Some(_), None) | (None, Some(_)) => {
            return Err(
                "incomplete client mTLS configuration: both client cert and key must be set"
                    .to_string(),
            );
        }
        (None, None) => {
            let fallback_cert = lookup(&[
                "MU_OBSERVABLE_HUB_SERVER_CERT",
                "MU_OBSERVABLE_SERVER_CERT",
                "MUOBSERVE_SERVER_CERT",
            ])
            .map(std::path::PathBuf::from)
            .or_else(|| {
                fallback_exists(
                    &[
                        std::path::Path::new("/etc/mu-observable-hub/tls/client.crt"),
                        std::path::Path::new(crate::config::CANONICAL_SERVER_CERT_PATH),
                    ],
                    &[
                        std::path::Path::new("/etc/muobserve/tls/client.crt"),
                        std::path::Path::new(crate::config::LEGACY_SERVER_CERT_PATH),
                    ],
                )
            });
            let fallback_key = lookup(&[
                "MU_OBSERVABLE_HUB_SERVER_KEY",
                "MU_OBSERVABLE_SERVER_KEY",
                "MUOBSERVE_SERVER_KEY",
            ])
            .map(std::path::PathBuf::from)
            .or_else(|| {
                fallback_exists(
                    &[
                        std::path::Path::new("/etc/mu-observable-hub/tls/client.key"),
                        std::path::Path::new(crate::config::CANONICAL_SERVER_KEY_PATH),
                    ],
                    &[
                        std::path::Path::new("/etc/muobserve/tls/client.key"),
                        std::path::Path::new(crate::config::LEGACY_SERVER_KEY_PATH),
                    ],
                )
            });
            match (fallback_cert, fallback_key) {
                (Some(c), Some(k)) if path_exists(&c) && path_exists(&k) => (Some(c), Some(k)),
                _ => (None, None),
            }
        }
    };

    Ok(IngressTlsPaths {
        ca_path,
        client_cert_path,
        client_key_path,
    })
}

fn build_ingress_tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let paths = resolve_ingress_tls_paths_with_lookup(
        crate::config::non_empty_env_first,
        crate::config::resolve_existing_path_with_fallback,
        |p| p.exists(),
    )?;

    build_ingress_tls_connector_from_paths(
        paths.ca_path.as_deref(),
        paths.client_cert_path.as_deref(),
        paths.client_key_path.as_deref(),
    )
}

fn build_ingress_tls_connector_from_paths(
    ca_path: Option<&std::path::Path>,
    client_cert_path: Option<&std::path::Path>,
    client_key_path: Option<&std::path::Path>,
) -> Result<tokio_rustls::TlsConnector, String> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_path) = ca_path {
        if let Ok(ca_bytes) = std::fs::read(ca_path) {
            let mut cursor = std::io::Cursor::new(ca_bytes);
            if let Ok(certs) = rustls::pki_types::CertificateDer::pem_reader_iter(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
            {
                for cert in certs {
                    let _ = root_store.add(cert);
                }
            }
        }
    }

    if root_store.is_empty() {
        for path in &[
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ] {
            if let Ok(ca_bytes) = std::fs::read(path) {
                let mut cursor = std::io::Cursor::new(ca_bytes);
                if let Ok(certs) = rustls::pki_types::CertificateDer::pem_reader_iter(&mut cursor)
                    .collect::<Result<Vec<_>, _>>()
                {
                    for cert in certs {
                        let _ = root_store.add(cert);
                    }
                    if !root_store.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    let builder = rustls::ClientConfig::builder().with_root_certificates(root_store);
    let client_cfg = match (client_cert_path, client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_bytes = std::fs::read(cert_path).map_err(|e| {
                format!(
                    "Failed to read TLS client cert '{}': {e}",
                    cert_path.display()
                )
            })?;
            let mut cert_cursor = std::io::Cursor::new(cert_bytes);
            let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
                rustls::pki_types::CertificateDer::pem_reader_iter(&mut cert_cursor)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("Failed to parse TLS client cert PEM: {e}"))?;

            let key_bytes = std::fs::read(key_path).map_err(|e| {
                format!(
                    "Failed to read TLS client key '{}': {e}",
                    key_path.display()
                )
            })?;
            let mut key_cursor = std::io::Cursor::new(key_bytes);
            let key = rustls::pki_types::PrivateKeyDer::from_pem_reader(&mut key_cursor)
                .map_err(|e| format!("Failed to parse TLS client key PEM: {e}"))?;

            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("Failed to build mTLS ClientConfig: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(
                "incomplete client mTLS configuration: both client cert and key must be provided"
                    .to_string(),
            );
        }
    };

    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
}

async fn forward_http(
    is_https: bool,
    host: String,
    port: u16,
    target_uri: &str,
    req: axum::extract::Request,
    child_ctx: &TraceContext,
) -> Result<axum::response::Response, String> {
    let tcp_stream = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("Connect failed to {host}:{port}: {e}"))?;

    let mut sender = if is_https {
        let connector = build_ingress_tls_connector()?;
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| format!("Invalid TLS server name '{host}': {e}"))?;
        let tls_stream = connector
            .connect(server_name, tcp_stream)
            .await
            .map_err(|e| format!("TLS connect failed to {host}:{port}: {e}"))?;
        let io = TokioIo::new(tls_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP/1.1 TLS handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    } else {
        let io = TokioIo::new(tcp_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP/1.1 plaintext handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    };

    // Bound body reading to 16MB via Limited
    const MAX_INGRESS_BODY_BYTES: usize = 16 * 1024 * 1024;
    let (parts, body) = req.into_parts();
    let limited = http_body_util::Limited::new(body, MAX_INGRESS_BODY_BYTES);
    let body_bytes = limited
        .collect()
        .await
        .map_err(|e| format!("Request body exceeds 16MB limit: {e}"))?
        .to_bytes();

    let mut forward_req = hyper::Request::builder()
        .method(parts.method)
        .uri(target_uri);

    for (name, val) in parts.headers {
        if let Some(n) = name {
            if n != hyper::header::HOST && n != "x-ingress-loop" {
                forward_req = forward_req.header(n, val);
            }
        }
    }

    let host_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    forward_req = forward_req.header(hyper::header::HOST, host_header);
    forward_req = forward_req.header("traceparent", child_ctx.to_traceparent());
    forward_req = forward_req.header("x-ingress-loop", "1");

    let forward_req = forward_req
        .body(Full::new(body_bytes))
        .map_err(|e| format!("Failed to build forward request: {e}"))?;

    let resp = sender
        .send_request(forward_req)
        .await
        .map_err(|e| format!("Upstream request failed: {e}"))?;

    let (resp_parts, resp_body) = resp.into_parts();
    let mut axum_resp = axum::response::Response::builder().status(resp_parts.status);
    for (name, val) in resp_parts.headers {
        if let Some(n) = name {
            axum_resp = axum_resp.header(n, val);
        }
    }

    axum_resp
        .body(axum::body::Body::new(resp_body))
        .map_err(|e| format!("Failed to construct axum response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_ingress_engine_routes_and_traceparent_injection() {
        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let engine = IngressEngine::new(store.clone(), "test-node".into());

        let routes = engine.get_route_dtos().await;
        assert_eq!(routes.len(), 5);

        let matched = engine.match_route("/api/reg/v1/packages").await;
        assert!(matched.is_some());
        assert_eq!(matched.unwrap().service_name, "muregist");

        let overview = engine.get_overview_dto().await;
        assert_eq!(overview.routes.len(), 5);
        assert!(!overview.upstreams.is_empty());
        assert!(overview.tls_health.is_none());

        engine
            .set_tls_health(TlsHealthDto {
                domain: "console.k3.internal".into(),
                certificate_issuer: "step-ca intermediate".into(),
                valid_until_epoch_ms: 1_705_000_000_000,
                days_remaining: 58,
                alpn_protocols: vec!["h2".into(), "http/1.1".into()],
                ocsp_stapling: true,
                mutual_tls: true,
            })
            .await;
        let overview = engine.get_overview_dto().await;
        assert!(overview.tls_health.is_some());
    }

    #[test]
    fn test_parse_host_port_with_base_path() {
        let (is_https, host, port, base) = parse_host_port("http://127.0.0.1:8443/api/");
        assert!(!is_https);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 8443);
        assert_eq!(base, "/api/");

        let (is_https, host, port, base) = parse_host_port("https://node-a");
        assert!(is_https);
        assert_eq!(host, "node-a");
        assert_eq!(port, 443);
        assert_eq!(base, "");

        let (is_https, host, port, base) = parse_host_port("http://node-a:8000");
        assert!(!is_https);
        assert_eq!(host, "node-a");
        assert_eq!(port, 8000);
        assert_eq!(base, "");

        let (is_https, host, port, base) = parse_host_port("http://[::1]:8080/api/");
        assert!(!is_https);
        assert_eq!(host, "::1");
        assert_eq!(port, 8080);
        assert_eq!(base, "/api/");

        let (is_https, host, port, base) = parse_host_port("https://[2001:db8::1]:8443");
        assert!(is_https);
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 8443);
        assert_eq!(base, "");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_route_obs_self_proxy_guard_returns_404_without_error_span() {
        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let engine = IngressEngine::new(store.clone(), "test-node".into());

        for unmounted in [
            "/api/obs/v1/causal-problems",
            "/api/obs/v1/diagnosis/problems",
            "/api/obs/v1/nonexistent",
        ] {
            let req = axum::extract::Request::builder()
                .method("GET")
                .uri(unmounted)
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = engine.proxy_request(req).await.expect("proxy_request");
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::NOT_FOUND,
                "unmounted path {unmounted} must return 404, not 508"
            );
        }

        // Verify zero mu-ingress ERROR spans (and zero spans total) were recorded
        {
            let conn = store.lock_conn().expect("lock conn");
            let error_span_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM v_traces WHERE service_name = 'mu-ingress' AND status_code = 'ERROR'",
                    [],
                    |r| r.get(0),
                )
                .expect("count error spans");
            assert_eq!(error_span_count, 0);
        }

        // Explicit self-port route under a different ID or overridden route-obs is also guarded
        engine.set_local_listen_addr("0.0.0.0:19480");
        engine.add_route(
            "route-obs",
            "/api/obs/",
            "http://localhost:19480/api/",
            "muobserve",
            true,
            false,
        );
        let req_self = axum::extract::Request::builder()
            .method("GET")
            .uri("/api/obs/v1/causal-problems")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp_self = engine.proxy_request(req_self).await.expect("proxy_request");
        assert_eq!(resp_self.status(), axum::http::StatusCode::NOT_FOUND);

        // Explicit non-self upstream MUST still proxy normally
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock");
        let mock_port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            use hyper::server::conn::http1;
            use hyper::service::service_fn;
            if let Ok((stream, _)) = listener.accept().await {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .body(Full::new(bytes::Bytes::from_static(b"proxied-ok")))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            }
        });

        engine.add_route(
            "route-obs",
            "/api/obs/",
            &format!("http://127.0.0.1:{mock_port}/api/"),
            "muobserve",
            true,
            false,
        );
        let req_ext = axum::extract::Request::builder()
            .method("GET")
            .uri("/api/obs/v1/external-only")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp_ext = engine.proxy_request(req_ext).await.expect("proxy_request");
        assert_eq!(resp_ext.status(), axum::http::StatusCode::OK);
        let body = resp_ext.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"proxied-ok");
        let _ = srv_handle.await;
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ci_controller_url_env_precedence() {
        use std::sync::Mutex;
        static CI_URL_LOCK: Mutex<()> = Mutex::new(());
        let _lock = CI_URL_LOCK.lock().expect("lock");
        let keys = [
            "MU_CI_CONTROLLER_URL",
            "MUCI_CONTROLLER_URL",
            "ACTIONRUNNER_CONTROLLER_URL",
        ];
        let saved: Vec<(&str, Option<String>)> =
            keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        for k in keys {
            std::env::remove_var(k);
        }

        // Legacy fallback
        std::env::set_var("ACTIONRUNNER_CONTROLLER_URL", "http://192.0.2.10:8001");
        let routes = IngressEngine::default_routes();
        let ci_route = routes.iter().find(|r| r.0 == "route-ci").unwrap();
        assert_eq!(ci_route.2, "http://192.0.2.10:8001/api/");

        // Intermediate MUCI_CONTROLLER_URL overrides ACTIONRUNNER_CONTROLLER_URL
        std::env::set_var("MUCI_CONTROLLER_URL", "http://192.0.2.20:8002/api");
        let routes = IngressEngine::default_routes();
        let ci_route = routes.iter().find(|r| r.0 == "route-ci").unwrap();
        assert_eq!(ci_route.2, "http://192.0.2.20:8002/api/");

        // Canonical MU_CI_CONTROLLER_URL overrides both
        std::env::set_var("MU_CI_CONTROLLER_URL", "http://192.0.2.30:8003");
        let routes = IngressEngine::default_routes();
        let ci_route = routes.iter().find(|r| r.0 == "route-ci").unwrap();
        assert_eq!(ci_route.2, "http://192.0.2.30:8003/api/");

        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_upstream_probe_verifies_mtls_and_rejects_unauthenticated_client() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut ca_params = CertificateParams::new(vec!["probe-ca".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "probe-ca");
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_params =
            CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cli_params =
            CertificateParams::new(vec!["mu-observable-hub.node-a".to_string()]).unwrap();
        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.crt");
        let cli_cert_path = dir.path().join("client.crt");
        let cli_key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

        let srv_cfg = crate::server::build_mtls_server_config(
            &ca_cert.pem(),
            &srv_cert.pem(),
            &srv_key.serialize_pem(),
        )
        .expect("server mTLS config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured_req = Arc::new(Mutex::new(String::new()));
        let captured_req_srv = Arc::clone(&captured_req);
        let srv_handle = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    let captured_req_conn = Arc::clone(&captured_req_srv);
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(stream).await {
                            let mut buf = [0u8; 256];
                            if let Ok(n) = tls.read(&mut buf).await {
                                let req_line = String::from_utf8_lossy(&buf[..n]).to_string();
                                if !req_line.is_empty() {
                                    *captured_req_conn.lock().unwrap() = req_line;
                                }
                                let _ = tls
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    .await;
                                let _ = tls.flush().await;
                            }
                        }
                    });
                }
            }
        });

        let target_url = format!("https://127.0.0.1:{port}/health");
        let mtls_connector = build_ingress_tls_connector_from_paths(
            Some(&ca_path),
            Some(&cli_cert_path),
            Some(&cli_key_path),
        )
        .expect("mTLS connector");
        assert!(
            probe_upstream_target(
                &target_url,
                "muregist",
                Duration::from_secs(2),
                Some(&mtls_connector)
            )
            .await,
            "HTTPS mTLS health probe with valid client cert must succeed"
        );
        assert!(
            captured_req
                .lock()
                .unwrap()
                .starts_with("GET /health HTTP/1.1\r\n"),
            "probe must issue GET /health HTTP/1.1"
        );

        let no_auth_connector = build_ingress_tls_connector_from_paths(Some(&ca_path), None, None)
            .expect("TLS connector without client cert");
        assert!(
            !probe_upstream_target(
                &target_url,
                "muregist",
                Duration::from_secs(2),
                Some(&no_auth_connector)
            )
            .await,
            "HTTPS mTLS health probe without client cert must fail against mTLS server"
        );

        srv_handle.abort();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_registry_url_env_precedence_and_normalization() {
        use std::sync::Mutex;
        static REG_URL_LOCK: Mutex<()> = Mutex::new(());
        let _lock = REG_URL_LOCK.lock().expect("lock");
        let keys = [
            "MU_REGISTRY_URL",
            "MUREGIST_URL",
            "MU_OBSERVABLE_HUB_REGISTRY_URL",
        ];
        let saved: Vec<(&str, Option<String>)> =
            keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        for k in keys {
            std::env::remove_var(k);
        }

        // Unset fallback preserves localhost:8443 defaults
        let routes = IngressEngine::default_routes();
        let reg = routes.iter().find(|r| r.0 == "route-reg").unwrap();
        let reg_v1 = routes.iter().find(|r| r.0 == "route-reg-v1").unwrap();
        assert_eq!(reg.2, "http://127.0.0.1:8443/api/");
        assert_eq!(reg_v1.2, "http://127.0.0.1:8443/api/v1/registry/");

        // Hub-specific fallback with trailing /api/
        std::env::set_var(
            "MU_OBSERVABLE_HUB_REGISTRY_URL",
            "https://registry.example.invalid:8443/api/",
        );
        let routes = IngressEngine::default_routes();
        let reg = routes.iter().find(|r| r.0 == "route-reg").unwrap();
        let reg_v1 = routes.iter().find(|r| r.0 == "route-reg-v1").unwrap();
        assert_eq!(reg.2, "https://registry.example.invalid:8443/api/");
        assert_eq!(
            reg_v1.2,
            "https://registry.example.invalid:8443/api/v1/registry/"
        );

        // MUREGIST_URL overrides MU_OBSERVABLE_HUB_REGISTRY_URL and trims trailing /api
        std::env::set_var("MUREGIST_URL", "https://registry.example.invalid:9443/api");
        let routes = IngressEngine::default_routes();
        let reg = routes.iter().find(|r| r.0 == "route-reg").unwrap();
        let reg_v1 = routes.iter().find(|r| r.0 == "route-reg-v1").unwrap();
        assert_eq!(reg.2, "https://registry.example.invalid:9443/api/");
        assert_eq!(
            reg_v1.2,
            "https://registry.example.invalid:9443/api/v1/registry/"
        );

        // Canonical MU_REGISTRY_URL overrides both and trims trailing slash
        std::env::set_var("MU_REGISTRY_URL", "https://registry.example.invalid:8443/");
        let routes = IngressEngine::default_routes();
        let reg = routes.iter().find(|r| r.0 == "route-reg").unwrap();
        let reg_v1 = routes.iter().find(|r| r.0 == "route-reg-v1").unwrap();
        assert_eq!(reg.2, "https://registry.example.invalid:8443/api/");
        assert_eq!(
            reg_v1.2,
            "https://registry.example.invalid:8443/api/v1/registry/"
        );

        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn test_ingress_mtls_env_var_resolution() {
        let mut vars = HashMap::new();
        vars.insert("MU_OBSERVABLE_HUB_MTLS_CA", "/custom/mtls/ca.crt");
        vars.insert("MU_OBSERVABLE_HUB_CA_CERT", "/other/ca.crt");
        vars.insert("MU_OBSERVABLE_HUB_MTLS_CERT", "/custom/mtls/client.crt");
        vars.insert("MU_OBSERVABLE_HUB_TLS_CLIENT_CERT", "/other/tls-client.crt");
        vars.insert("MU_OBSERVABLE_HUB_MTLS_KEY", "/custom/mtls/client.key");
        vars.insert("MU_OBSERVABLE_HUB_TLS_CLIENT_KEY", "/other/tls-client.key");

        let paths = resolve_ingress_tls_paths_with_lookup(
            |keys| {
                crate::config::non_empty_env_first_with_lookup(keys, |k| {
                    vars.get(k).map(|v| (*v).to_string())
                })
            },
            |_, _| None,
            |_| false,
        )
        .expect("MU_OBSERVABLE_HUB_MTLS_* resolution");
        assert_eq!(
            paths.ca_path,
            Some(std::path::PathBuf::from("/custom/mtls/ca.crt"))
        );
        assert_eq!(
            paths.client_cert_path,
            Some(std::path::PathBuf::from("/custom/mtls/client.crt"))
        );
        assert_eq!(
            paths.client_key_path,
            Some(std::path::PathBuf::from("/custom/mtls/client.key"))
        );

        // Incomplete pair (cert set without key) must fail closed
        vars.remove("MU_OBSERVABLE_HUB_MTLS_KEY");
        vars.remove("MU_OBSERVABLE_HUB_TLS_CLIENT_KEY");
        let err = resolve_ingress_tls_paths_with_lookup(
            |keys| {
                crate::config::non_empty_env_first_with_lookup(keys, |k| {
                    vars.get(k).map(|v| (*v).to_string())
                })
            },
            |_, _| None,
            |_| false,
        )
        .expect_err("incomplete mTLS pair must error");
        assert!(err.contains("incomplete client mTLS configuration"));

        // Legacy MUOBSERVE_TLS_CLIENT_{CERT,KEY} fallback remains supported
        let mut legacy = HashMap::new();
        legacy.insert("MUOBSERVE_TLS_CLIENT_CERT", "/legacy/client.crt");
        legacy.insert("MUOBSERVE_TLS_CLIENT_KEY", "/legacy/client.key");
        let legacy_paths = resolve_ingress_tls_paths_with_lookup(
            |keys| {
                crate::config::non_empty_env_first_with_lookup(keys, |k| {
                    legacy.get(k).map(|v| (*v).to_string())
                })
            },
            |_, _| None,
            |_| false,
        )
        .expect("legacy MUOBSERVE_TLS_CLIENT_* fallback");
        assert_eq!(
            legacy_paths.client_cert_path,
            Some(std::path::PathBuf::from("/legacy/client.crt"))
        );
        assert_eq!(
            legacy_paths.client_key_path,
            Some(std::path::PathBuf::from("/legacy/client.key"))
        );
    }

    #[test]
    fn test_default_routes_registers_optional_model_runner_and_auth_probes() {
        // When unset, preserves exact 5 default routes
        let unset = IngressEngine::default_routes_with_lookup(|_| None);
        assert_eq!(unset.len(), 5);
        assert!(!unset.iter().any(|r| r.0 == "route-mr"));
        assert!(!unset.iter().any(|r| r.0 == "route-auth"));

        // Blank values are ignored
        let mut blank = HashMap::new();
        blank.insert("MU_MODEL_RUNNER_URL", "   ");
        blank.insert("MU_AUTH_PROBE_URL", "");
        let blank_routes =
            IngressEngine::default_routes_with_lookup(|k| blank.get(k).map(|v| (*v).to_string()));
        assert_eq!(blank_routes.len(), 5);

        // Fallback vars JERO_MANAGER_URL and MU_OBSERVABLE_HUB_AUTH_PROBE_URL register both routes
        let mut fallback = HashMap::new();
        fallback.insert(
            "JERO_MANAGER_URL",
            "https://worker-riscv64.example.invalid:8443",
        );
        fallback.insert(
            "MU_OBSERVABLE_HUB_AUTH_PROBE_URL",
            "https://node-a.example.invalid:9444/health",
        );
        let fb_routes = IngressEngine::default_routes_with_lookup(|k| {
            fallback.get(k).map(|v| (*v).to_string())
        });
        assert_eq!(fb_routes.len(), 7);
        let mr = fb_routes.iter().find(|r| r.0 == "route-mr").unwrap();
        assert_eq!(mr.1, "/api/mr/");
        assert_eq!(mr.2, "https://worker-riscv64.example.invalid:8443");
        assert_eq!(mr.3, "jero-manager");
        assert!(mr.4);
        assert!(!mr.5);
        let auth = fb_routes.iter().find(|r| r.0 == "route-auth").unwrap();
        assert_eq!(auth.1, "/api/auth/");
        assert_eq!(auth.2, "https://node-a.example.invalid:9444/health");
        assert_eq!(auth.3, "mu-auth");
        assert!(auth.4);
        assert!(!auth.5);

        // Primary vars override fallbacks
        let mut primary = fallback.clone();
        primary.insert(
            "MU_MODEL_RUNNER_URL",
            "https://worker-riscv64.example.invalid:8443/v1/models",
        );
        primary.insert(
            "MU_AUTH_PROBE_URL",
            "https://node-a.example.invalid:9444/api/health",
        );
        let pri_routes =
            IngressEngine::default_routes_with_lookup(|k| primary.get(k).map(|v| (*v).to_string()));
        assert_eq!(
            pri_routes.iter().find(|r| r.0 == "route-mr").unwrap().2,
            "https://worker-riscv64.example.invalid:8443/v1/models"
        );
        assert_eq!(
            pri_routes.iter().find(|r| r.0 == "route-auth").unwrap().2,
            "https://node-a.example.invalid:9444/api/health"
        );
    }

    #[test]
    fn test_resolve_probe_path_and_status_line_validation() {
        assert_eq!(
            resolve_probe_path(
                "https://worker-riscv64.example.invalid:8443",
                "jero-manager"
            ),
            "/v1/models"
        );
        assert_eq!(
            resolve_probe_path(
                "https://worker-riscv64.example.invalid:8443/api/",
                "jero-manager"
            ),
            "/v1/models"
        );
        assert_eq!(
            resolve_probe_path(
                "https://worker-riscv64.example.invalid:8443/v1/models",
                "jero-manager"
            ),
            "/v1/models"
        );
        assert_eq!(
            resolve_probe_path(
                "https://worker-riscv64.example.invalid:8443/api/mr/v1/status",
                "jero-manager"
            ),
            "/api/mr/v1/status"
        );
        assert_eq!(
            resolve_probe_path("https://node-a.example.invalid:8443/api/", "muregist"),
            "/health"
        );
        assert_eq!(
            resolve_probe_path("https://node-a.example.invalid:9444/api/health", "mu-auth"),
            "/api/health"
        );

        assert!(is_healthy_probe_status_line(b"HTTP/1.1 200 OK\r\n"));
        assert!(is_healthy_probe_status_line(b"HTTP/1.1 204 No Content\r\n"));
        assert!(is_healthy_probe_status_line(b"HTTP/1.1 302 Found\r\n"));
        assert!(is_healthy_probe_status_line(
            b"HTTP/1.1 401 Unauthorized\r\n"
        ));
        assert!(is_healthy_probe_status_line(b"HTTP/1.1 403 Forbidden\r\n"));
        assert!(!is_healthy_probe_status_line(b""));
        assert!(!is_healthy_probe_status_line(b"HTTP/1.1 404 Not Found\r\n"));
        assert!(!is_healthy_probe_status_line(
            b"HTTP/1.1 500 Internal Server Error\r\n"
        ));
        assert!(!is_healthy_probe_status_line(
            b"HTTP/1.1 503 Service Unavailable\r\n"
        ));
        assert!(!is_healthy_probe_status_line(b"GARBAGE\r\n"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_upstream_probe_jero_manager_uses_v1_models_and_checks_status() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut ca_params = CertificateParams::new(vec!["probe-ca".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "probe-ca");
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cli_params = CertificateParams::new(vec!["hub.node-a".to_string()]).unwrap();
        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.crt");
        let cli_cert_path = dir.path().join("client.crt");
        let cli_key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

        let srv_cfg = crate::server::build_mtls_server_config(
            &ca_cert.pem(),
            &srv_cert.pem(),
            &srv_key.serialize_pem(),
        )
        .expect("server mTLS config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(stream).await {
                            let mut buf = [0u8; 256];
                            if let Ok(n) = tls.read(&mut buf).await {
                                let req = String::from_utf8_lossy(&buf[..n]);
                                let resp = if req.starts_with("GET /v1/models ") {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".as_slice()
                                } else if req.starts_with("GET /api/mr/v1/status ") {
                                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
                                        .as_slice()
                                } else {
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                                        .as_slice()
                                };
                                let _ = tls.write_all(resp).await;
                                let _ = tls.flush().await;
                            }
                        }
                    });
                }
            }
        });

        let connector = build_ingress_tls_connector_from_paths(
            Some(&ca_path),
            Some(&cli_cert_path),
            Some(&cli_key_path),
        )
        .expect("connector");

        assert!(
            probe_upstream_target(
                &format!("https://127.0.0.1:{port}"),
                "jero-manager",
                Duration::from_secs(2),
                Some(&connector)
            )
            .await,
            "jero-manager base URL must probe GET /v1/models and accept 200"
        );
        assert!(
            probe_upstream_target(
                &format!("https://127.0.0.1:{port}/api/mr/v1/status"),
                "jero-manager",
                Duration::from_secs(2),
                Some(&connector)
            )
            .await,
            "auth-protected /api/mr/v1/status returning 401 must be treated as reachable"
        );
        assert!(
            !probe_upstream_target(
                &format!("https://127.0.0.1:{port}/health"),
                "jero-manager",
                Duration::from_secs(2),
                Some(&connector)
            )
            .await,
            "explicit 404 response must fail the health probe"
        );

        srv_handle.abort();
    }
}
