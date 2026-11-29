// SPDX-License-Identifier: AGPL-3.0-only
//! Authorization gate and fail-closed `mu-auth` folio policy enforcement for observability
//! and platform control endpoints.

use std::collections::{BTreeSet, HashMap};
use std::io::{Cursor, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use mu_auth::{
    canonical_super_operator_folios, constant_time_str_eq, evaluate_session, has_unredacted_read,
    resolve_secret_value, EdgeAuthConfig, FolioCatalog, FolioError, FolioId, GithubEdgeAuthAdapter,
    Principal, RoleCatalog, RoleFolioIndex, RoleId, RoleLease, RoleLeases, RoleSpec,
    SessionIntrospectionResponse, SessionInvalidationEvent, StepUpRequirement,
    POLICY_OBS_UNREDACTED_READ, POLICY_SYSTEM_UNREDACTED_READ, SUPER_OPERATOR_ROLE_ID,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::json;

/// Default TTL (15 seconds) for cached `mu-ci-controller` session introspection entries.
pub const DEFAULT_INTROSPECTION_CACHE_TTL_MS: u64 = 15_000;
const INTROSPECTION_IO_TIMEOUT: Duration = Duration::from_secs(2);
const SSE_READ_POLL_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_INTROSPECTION_RESPONSE_BYTES: usize = 262_144;

/// Granular `mu-auth` policy permission required by an observability or platform control endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObsPermission {
    /// Read overall 7-subsystem operational status (`system:status.read`).
    SystemStatusRead,
    /// Read Smartscape dependency topology (`obs:smartscape.read`).
    SmartscapeRead,
    /// Read active SLO degradation and causal problem feeds (`obs:problems.read`).
    ProblemsRead,
    /// Query distributed W3C traces and PurePath waterfalls (`obs:traces.read`).
    TracesRead,
    /// Query sanitized OpenTelemetry log records and CI job logs (`obs:logs.read`).
    LogsRead,
    /// Read unredacted non-secret log paths and URIs (`obs:unredacted.read` or `system:unredacted.read`).
    UnredactedRead,
    /// Read hardware and service benchmark telemetry (`obs:metrics.read`).
    MetricsRead,
    /// Inspect DuckDB/Parquet analytics store status (`obs:store.read`).
    StoreRead,
    /// Inspect telemetry collector ingress routes and upstreams (`obs:ingress.read`).
    IngressRead,
    /// Mutate ingress routing or TLS configuration (`obs:ingress.write`).
    IngressWrite,
    /// Read detailed operator maintenance records (`platform:maintenance.read`).
    PlatformMaintenanceRead,
    /// Manage subsystem maintenance overrides (`platform:maintenance.write`).
    PlatformMaintenanceWrite,
}

impl ObsPermission {
    /// Returns the canonical `mu-auth` [`mu_auth::PolicyId`] string for this permission.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemStatusRead => "system:status.read",
            Self::SmartscapeRead => "obs:smartscape.read",
            Self::ProblemsRead => "obs:problems.read",
            Self::TracesRead => "obs:traces.read",
            Self::LogsRead => "obs:logs.read",
            Self::UnredactedRead => POLICY_OBS_UNREDACTED_READ,
            Self::MetricsRead => "obs:metrics.read",
            Self::StoreRead => "obs:store.read",
            Self::IngressRead => "obs:ingress.read",
            Self::IngressWrite => "obs:ingress.write",
            Self::PlatformMaintenanceRead => "platform:maintenance.read",
            Self::PlatformMaintenanceWrite => "platform:maintenance.write",
        }
    }

    /// Returns `true` when this permission mutates ingress or platform maintenance state.
    #[must_use]
    pub const fn is_write_permission(self) -> bool {
        matches!(self, Self::IngressWrite | Self::PlatformMaintenanceWrite)
    }
}

/// Verified caller identity and resolved `mu-auth` policy grants returned by [`ObsAuthVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub authenticated: bool,
    pub is_anonymous: bool,
    pub subject: Option<String>,
    pub folios: Vec<String>,
    pub granted_policies: Vec<String>,
}

impl AuthContext {
    /// Returns `true` when `policy` was granted by the evaluated session.
    #[must_use]
    pub fn has_policy(&self, policy: &str) -> bool {
        self.granted_policies.iter().any(|p| p == policy)
    }

    /// Returns `true` when an authenticated caller may view unredacted non-secret paths/URIs
    /// via `obs:unredacted.read` or `system:unredacted.read`.
    #[must_use]
    pub fn has_unredacted_read(&self) -> bool {
        self.authenticated
            && !self.is_anonymous
            && (self.has_policy(POLICY_OBS_UNREDACTED_READ)
                || self.has_policy(POLICY_SYSTEM_UNREDACTED_READ))
    }

    /// Returns `true` when an authenticated caller may view full non-anonymous observability/status details.
    #[must_use]
    pub fn can_read_full_observability(&self) -> bool {
        self.authenticated
            && !self.is_anonymous
            && (self.has_policy("platform:maintenance.read") || self.has_policy("obs:ingress.read"))
    }
}

/// Fail-closed authorization error returned when a caller lacks a required `mu-auth` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRejection {
    pub message: &'static str,
    pub realm: &'static str,
}

/// Authorization policy verifier trait implemented by [`MuAuthFolioVerifier`].
pub trait ObsAuthVerifier: Send + Sync {
    /// Evaluates `headers` against `permission`, failing closed when access is denied.
    fn authorize(
        &self,
        headers: &HeaderMap,
        permission: ObsPermission,
    ) -> Result<AuthContext, AuthRejection>;
}

#[derive(Debug, Clone)]
struct PrincipalBinding {
    passkey_count: usize,
    bound_roles: BTreeSet<RoleId>,
    leases: RoleLeases,
}

#[derive(Debug)]
struct PolicyEngineState {
    folio_catalog: FolioCatalog,
    role_catalog: RoleCatalog,
    role_folio_index: RoleFolioIndex,
    edge_adapter: Option<GithubEdgeAuthAdapter>,
    principals: HashMap<String, PrincipalBinding>,
    service_token_override: Option<String>,
}

/// Configuration for live `mu-ci-controller` mTLS session introspection and SSE invalidation.
#[derive(Debug, Clone)]
pub struct IntrospectionClientConfig {
    /// Base URL or `/internal/auth/v1/sessions` URL for `mu-ci-controller` introspection.
    pub introspection_url: String,
    /// Optional explicit SSE stream URL (defaults to `/internal/auth/v1/events` on `introspection_url`).
    pub events_url: Option<String>,
    /// PEM-encoded `step-ca` CA certificate bundle.
    pub ca_cert_pem: Option<String>,
    /// PEM-encoded mTLS client certificate presented to `mu-ci-controller`.
    pub client_cert_pem: Option<String>,
    /// PEM-encoded mTLS client private key.
    pub client_key_pem: Option<String>,
    /// Short TTL (milliseconds) for cached session introspection entries.
    pub cache_ttl_ms: u64,
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    is_https: bool,
    host: String,
    port: u16,
    base_path: String,
    explicit_path: Option<String>,
}

impl ParsedEndpoint {
    fn session_path(&self, login: &str) -> Result<String, String> {
        let trimmed = login.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains("..")
            || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err("Invalid principal login for introspection path".to_string());
        }
        Ok(format!(
            "{}/internal/auth/v1/sessions/{}",
            self.base_path, trimmed
        ))
    }

    fn events_path(&self) -> String {
        self.explicit_path
            .clone()
            .unwrap_or_else(|| format!("{}/internal/auth/v1/events", self.base_path))
    }

    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone)]
struct CachedSessionEntry {
    session: SessionIntrospectionResponse,
    fetched_at_ms: u64,
}

#[derive(Debug)]
struct IntrospectionRuntime {
    sessions_endpoint: Result<ParsedEndpoint, String>,
    tls_config: Result<Option<Arc<ClientConfig>>, String>,
    cache_ttl_ms: u64,
    cache: Arc<RwLock<HashMap<String, CachedSessionEntry>>>,
    stop_flag: Arc<AtomicBool>,
}

impl Drop for IntrospectionRuntime {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
    }
}

impl IntrospectionRuntime {
    fn start(cfg: IntrospectionClientConfig) -> Self {
        let sessions_endpoint = parse_introspection_endpoint(&cfg.introspection_url, false);
        let events_endpoint = match cfg.events_url.as_deref() {
            Some(raw) => parse_introspection_endpoint(raw, true),
            None => sessions_endpoint.clone(),
        };
        let needs_https = sessions_endpoint.as_ref().is_ok_and(|e| e.is_https)
            || events_endpoint.as_ref().is_ok_and(|e| e.is_https);

        let tls_config = if needs_https {
            build_mtls_client_config(
                cfg.ca_cert_pem.as_deref(),
                cfg.client_cert_pem.as_deref(),
                cfg.client_key_pem.as_deref(),
            )
            .map(Some)
        } else {
            Ok(None)
        };

        let cache_ttl_ms = cfg.cache_ttl_ms.clamp(100, 300_000);
        let cache = Arc::new(RwLock::new(HashMap::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));

        if let (Ok(ev_ep), Ok(tls_opt)) = (events_endpoint.clone(), tls_config.clone()) {
            let ev_cache = Arc::clone(&cache);
            let ev_stop = Arc::clone(&stop_flag);
            let _ = std::thread::Builder::new()
                .name("mu-auth-sse-invalidator".to_string())
                .spawn(move || {
                    run_sse_invalidation_loop(ev_ep, tls_opt, ev_cache, ev_stop);
                });
        }

        Self {
            sessions_endpoint,
            tls_config,
            cache_ttl_ms,
            cache,
            stop_flag,
        }
    }

    fn invalidate(&self, login: &str) {
        if let Ok(mut guard) = self.cache.write() {
            if login.trim() == "*" {
                guard.clear();
            } else {
                guard.remove(&login.trim().to_ascii_lowercase());
            }
        }
    }

    fn evaluate_session(
        &self,
        login: &str,
        permission: ObsPermission,
        now_ms: u64,
    ) -> Result<AuthContext, AuthRejection> {
        let login_lower = login.trim().to_ascii_lowercase();
        if login_lower.is_empty() {
            return Err(AuthRejection {
                message: "Unauthorized: missing principal identity",
                realm: "mu-observe",
            });
        }

        let cached_opt = self
            .cache
            .read()
            .ok()
            .and_then(|guard| guard.get(&login_lower).cloned())
            .filter(|entry| {
                now_ms < entry.fetched_at_ms.saturating_add(self.cache_ttl_ms)
                    && (entry.session.revoked || entry.session.is_valid_at(now_ms))
            });

        let session = if let Some(entry) = cached_opt {
            entry.session
        } else {
            let endpoint = self.sessions_endpoint.as_ref().map_err(|_| AuthRejection {
                message: "Unauthorized: auth introspection endpoint misconfigured",
                realm: "mu-observe",
            })?;
            let tls_opt = self.tls_config.as_ref().map_err(|_| AuthRejection {
                message: "Unauthorized: mTLS client credentials unavailable for introspection",
                realm: "mu-observe",
            })?;
            let fetched = match fetch_session_blocking(endpoint, tls_opt.as_ref(), login.trim()) {
                Ok(sess) => sess,
                Err(_) => {
                    self.invalidate(&login_lower);
                    return Err(AuthRejection {
                        message: "Unauthorized: session introspection failed closed",
                        realm: "mu-observe",
                    });
                }
            };
            if let Ok(mut guard) = self.cache.write() {
                guard.insert(
                    login_lower.clone(),
                    CachedSessionEntry {
                        session: fetched.clone(),
                        fetched_at_ms: now_ms,
                    },
                );
            }
            fetched
        };

        if !session.is_valid_at(now_ms) {
            return Err(AuthRejection {
                message: "Unauthorized: session revoked or expired",
                realm: "mu-observe",
            });
        }

        if permission.is_write_permission() && session.principal.trim().is_empty() {
            return Err(AuthRejection {
                message: "Unauthorized: authenticated principal required",
                realm: "mu-observe",
            });
        }

        let allowed = match permission {
            ObsPermission::UnredactedRead => {
                session.has_unredacted_read_at(POLICY_OBS_UNREDACTED_READ, now_ms)
            }
            _ => session.has_policy_at(permission.as_str(), now_ms),
        };
        if !allowed {
            return Err(AuthRejection {
                message: if permission.is_write_permission() {
                    "Unauthorized: missing required administrative mu-auth folio"
                } else {
                    "Unauthorized: missing required read mu-auth folio"
                },
                realm: if permission == ObsPermission::IngressWrite {
                    "mu-ingress"
                } else {
                    "mu-observe"
                },
            });
        }

        Ok(AuthContext {
            authenticated: true,
            is_anonymous: false,
            subject: Some(session.principal),
            folios: session.active_roles.into_iter().collect(),
            granted_policies: session.active_policies.into_iter().collect(),
        })
    }
}

/// Fail-closed authorization verifier powered by `mu-auth` [`FolioCatalog`], [`RoleCatalog`],
/// [`RoleFolioIndex`], [`GithubEdgeAuthAdapter`], and [`evaluate_session`].
#[derive(Debug)]
pub struct MuAuthFolioVerifier {
    state: RwLock<PolicyEngineState>,
    introspection: Option<IntrospectionRuntime>,
}

impl Default for MuAuthFolioVerifier {
    fn default() -> Self {
        Self::from_env()
    }
}

impl MuAuthFolioVerifier {
    /// Constructs a verifier from environment configuration.
    ///
    /// - When `MU_OBSERVABLE_HUB_PROXY_SECRET` / `MU_OBSERVABLE_HUB_PROXY_SECRET_FILE` (or legacy
    ///   `MU_OBSERVABLE_PROXY_SECRET*` / `MUOBSERVE_PROXY_SECRET*`) is configured, edge proxy
    ///   authentication is strictly enforced via [`GithubEdgeAuthAdapter`], and anonymous visitors
    ///   receive only `folio:system:status` unless overridden by
    ///   `MU_OBSERVABLE_HUB_ANONYMOUS_FOLIOS` / `MUOBSERVE_ANONYMOUS_FOLIOS` or
    ///   `MU_OBSERVABLE_HUB_ANONYMOUS_LOCKDOWN=true`.
    /// - When `MU_OBSERVABLE_HUB_ANONYMOUS_LOCKDOWN=true`, anonymous visitors receive `[]`
    ///   (returning `401` on all endpoints).
    #[must_use]
    pub fn from_env() -> Self {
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
        let edge_adapter = EdgeAuthConfig::with_secret_and_loopback(proxy_secret.as_deref(), false)
            .ok()
            .map(GithubEdgeAuthAdapter::new);

        let lockdown = crate::config::parse_bool_env_first(
            &[
                "MU_OBSERVABLE_HUB_ANONYMOUS_LOCKDOWN",
                "MU_OBSERVABLE_ANONYMOUS_LOCKDOWN",
                "MUOBSERVE_ANONYMOUS_LOCKDOWN",
            ],
            false,
        );
        let explicit_folios = crate::config::env_var_first(&[
            "MU_OBSERVABLE_HUB_ANONYMOUS_FOLIOS",
            "MU_OBSERVABLE_ANONYMOUS_FOLIOS",
            "MUOBSERVE_ANONYMOUS_FOLIOS",
        ]);
        let status_flag = crate::config::parse_bool_env_first(
            &[
                "MU_OBSERVABLE_HUB_ANONYMOUS_STATUS_READ",
                "MU_OBSERVABLE_ANONYMOUS_STATUS_READ",
                "MUOBSERVE_ANONYMOUS_STATUS_READ",
            ],
            true,
        );
        let default_obs = edge_adapter.is_none();
        let obs_flag = crate::config::parse_bool_env_first(
            &[
                "MU_OBSERVABLE_HUB_ANONYMOUS_OBS_READ",
                "MU_OBSERVABLE_ANONYMOUS_OBS_READ",
                "MUOBSERVE_ANONYMOUS_OBS_READ",
            ],
            default_obs,
        );

        let anon_folio_ids: Vec<String> = if lockdown {
            Vec::new()
        } else if let Some(raw_list) = explicit_folios {
            parse_anonymous_folio_list(&raw_list)
        } else {
            let mut list = Vec::new();
            if status_flag {
                list.push("folio:system:status".to_string());
            }
            if obs_flag {
                list.push("folio:obs:read".to_string());
            }
            list
        };

        let anon_refs: Vec<&str> = anon_folio_ids.iter().map(String::as_str).collect();
        let introspection_cfg = introspection_config_from_env();
        let verifier = Self::build_internal(edge_adapter, &anon_refs, None, introspection_cfg);

        if verifier.introspection.is_none() {
            if let Some(op_users) = crate::config::non_empty_env_first(&[
                "MU_OBSERVABLE_HUB_OPERATOR_USERS",
                "MU_OBSERVABLE_OPERATOR_USERS",
                "MUOBSERVE_OPERATOR_USERS",
            ]) {
                let role_catalog = verifier.state.read().expect("lock").role_catalog.clone();
                let now_ms = current_epoch_ms();
                for login in op_users.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let (_, leases) =
                        full_operator_principal_and_leases(&role_catalog, login, now_ms);
                    verifier.bind_principal(
                        login,
                        1,
                        &[
                            "viewer",
                            "ingress-admin",
                            "platform-admin",
                            SUPER_OPERATOR_ROLE_ID,
                        ],
                        leases,
                    );
                }
            }
        }

        verifier
    }

    /// Builds a strict locked-down verifier where anonymous visitors have zero folios (`401` on all routes).
    #[must_use]
    pub fn locked_down(edge_secret: Option<&str>) -> Self {
        let edge_adapter = edge_secret
            .and_then(|s| EdgeAuthConfig::with_proxy_secret(s).ok())
            .map(GithubEdgeAuthAdapter::new);
        Self::build_internal(edge_adapter, &[], None, None)
    }

    /// Builds a verifier granting anonymous visitors only `folio:system:status` (redacted status reads)
    /// while locking down all observability reads and control writes (`401`).
    #[must_use]
    pub fn public_status_only(edge_secret: Option<&str>) -> Self {
        let edge_adapter = edge_secret
            .and_then(|s| EdgeAuthConfig::with_proxy_secret(s).ok())
            .map(GithubEdgeAuthAdapter::new);
        Self::build_internal(edge_adapter, &["folio:system:status"], None, None)
    }

    /// Builds a verifier backed by live `mu-ci-controller` mTLS session introspection and SSE invalidation.
    #[must_use]
    pub fn with_mtls_introspection(
        edge_secret: Option<&str>,
        anonymous_folios: &[&str],
        introspection: IntrospectionClientConfig,
    ) -> Self {
        let edge_adapter = edge_secret
            .and_then(|s| EdgeAuthConfig::with_proxy_secret(s).ok())
            .map(GithubEdgeAuthAdapter::new);
        Self::build_internal(edge_adapter, anonymous_folios, None, Some(introspection))
    }

    /// Invalidates a cached mTLS introspection entry for `login` (or `"*"` to clear all entries).
    pub fn invalidate_cached_session(&self, login: &str) {
        if let Some(ref rt) = self.introspection {
            rt.invalidate(login);
        }
    }

    /// Builds a verifier with custom anonymous toggle compatibility and optional edge proxy secret.
    #[must_use]
    pub fn with_anonymous_policy(status_read_enabled: bool, obs_read_enabled: bool) -> Self {
        let mut folios = Vec::new();
        if status_read_enabled {
            folios.push("folio:system:status");
        }
        if obs_read_enabled {
            folios.push("folio:obs:read");
        }
        Self::build_internal(None, &folios, None, None)
    }

    /// Configures an explicit in-memory operator Bearer token (for isolated tests without global env mutation).
    pub fn set_service_token_for_test(&self, token: Option<&str>) {
        if let Ok(mut guard) = self.state.write() {
            guard.service_token_override = token.and_then(resolve_secret_value);
        }
    }

    /// Updates anonymous read folios dynamically (`folio:system:status`, `folio:obs:read`).
    pub fn set_anonymous_policy(&self, status_read_enabled: bool, obs_read_enabled: bool) {
        let mut wanted = BTreeSet::new();
        if status_read_enabled {
            wanted.insert(FolioId::new("folio:system:status").expect("valid folio"));
        }
        if obs_read_enabled {
            wanted.insert(FolioId::new("folio:obs:read").expect("valid folio"));
        }
        if let Ok(mut guard) = self.state.write() {
            let catalog = guard.folio_catalog.clone();
            let _ = guard
                .role_folio_index
                .set_anonymous_folios(wanted, &catalog);
        }
    }

    /// Registers an authenticated GitHub principal, enrolled Passkey count, bound roles, and active leases.
    pub fn bind_principal(
        &self,
        login: &str,
        passkey_count: usize,
        bound_roles: &[&str],
        leases: RoleLeases,
    ) {
        let role_set: BTreeSet<RoleId> = bound_roles
            .iter()
            .filter_map(|r| RoleId::new(*r).ok())
            .collect();
        if let Ok(mut guard) = self.state.write() {
            guard.principals.insert(
                login.trim().to_ascii_lowercase(),
                PrincipalBinding {
                    passkey_count,
                    bound_roles: role_set,
                    leases,
                },
            );
        }
    }

    /// Activates an elective role (such as `ingress-admin`) for an already bound principal.
    pub fn enable_elective_role(&self, login: &str, role_id: &str) -> Result<(), FolioError> {
        let role = RoleId::new(role_id)?;
        let mut guard = self.state.write().expect("auth lock");
        let role_catalog = guard.role_catalog.clone();
        let entry = guard
            .principals
            .get_mut(&login.trim().to_ascii_lowercase())
            .ok_or_else(|| FolioError::UnauthorizedActivation {
                role: role_id.to_string(),
            })?;
        let principal = Principal::Authenticated {
            login: login.trim().to_string(),
            passkey_count: entry.passkey_count,
            bound_roles: entry.bound_roles.clone(),
        };
        entry
            .leases
            .enable_elective(&role_catalog, &principal, &role, true)?;
        Ok(())
    }

    /// Activates a short-lived `Timed` role (such as `platform-admin`) enforcing `mu-auth` Passkey & TTL rules.
    pub fn activate_timed_role(
        &self,
        login: &str,
        role_id: &str,
        step_up_verified: bool,
        now_ms: u64,
    ) -> Result<RoleLease, FolioError> {
        let role = RoleId::new(role_id)?;
        let mut guard = self.state.write().expect("auth lock");
        let role_catalog = guard.role_catalog.clone();
        let entry = guard
            .principals
            .get_mut(&login.trim().to_ascii_lowercase())
            .ok_or_else(|| FolioError::UnauthorizedActivation {
                role: role_id.to_string(),
            })?;
        let principal = Principal::Authenticated {
            login: login.trim().to_string(),
            passkey_count: entry.passkey_count,
            bound_roles: entry.bound_roles.clone(),
        };
        let lease = entry.leases.activate_timed(
            &role_catalog,
            &principal,
            &role,
            now_ms,
            step_up_verified,
        )?;
        Ok(lease.clone())
    }

    /// Extends an active renewable `Timed` role lease (such as `super-operator`) within its final
    /// renewal window after fresh Passkey step-up verification.
    pub fn renew_timed_role(
        &self,
        login: &str,
        role_id: &str,
        step_up_verified: bool,
        now_ms: u64,
    ) -> Result<RoleLease, FolioError> {
        let role = RoleId::new(role_id)?;
        let mut guard = self.state.write().expect("auth lock");
        let role_catalog = guard.role_catalog.clone();
        let entry = guard
            .principals
            .get_mut(&login.trim().to_ascii_lowercase())
            .ok_or_else(|| FolioError::UnauthorizedActivation {
                role: role_id.to_string(),
            })?;
        let principal = Principal::Authenticated {
            login: login.trim().to_string(),
            passkey_count: entry.passkey_count,
            bound_roles: entry.bound_roles.clone(),
        };
        let lease =
            entry
                .leases
                .renew_timed(&role_catalog, &principal, &role, now_ms, step_up_verified)?;
        Ok(lease.clone())
    }

    /// Records explicit user activity to extend active idle timers up to each lease's hard deadline.
    pub fn record_activity(&self, login: &str, now_ms: u64) {
        if let Ok(mut guard) = self.state.write() {
            if let Some(entry) = guard.principals.get_mut(&login.trim().to_ascii_lowercase()) {
                let _ = entry.leases.record_activity(now_ms);
            }
        }
    }

    fn build_internal(
        edge_adapter: Option<GithubEdgeAuthAdapter>,
        anonymous_folios: &[&str],
        service_token_override: Option<String>,
        introspection_cfg: Option<IntrospectionClientConfig>,
    ) -> Self {
        let folio_catalog = FolioCatalog::with_canonical_manifests();

        let viewer_id = RoleId::new("viewer").expect("valid role");
        let ingress_admin_id = RoleId::new("ingress-admin").expect("valid role");
        let platform_admin_id = RoleId::new("platform-admin").expect("valid role");
        let super_operator_id = RoleId::new(SUPER_OPERATOR_ROLE_ID).expect("valid role");

        let role_catalog = RoleCatalog::from_roles([
            RoleSpec::pinned_baseline(
                viewer_id.clone(),
                Some("Baseline Viewer"),
                "Read-only access to operational status, observability views, and maintenance banners",
            )
            .expect("valid viewer role"),
            RoleSpec::elective(
                ingress_admin_id.clone(),
                Some("Ingress Admin"),
                "Manage dynamic ingress reverse-proxy routes and TLS health",
                StepUpRequirement::Passkey,
            )
            .expect("valid ingress admin role"),
            RoleSpec::timed(
                platform_admin_id.clone(),
                Some("Platform Admin"),
                "Time-bounded Passkey-gated platform maintenance & administrative control",
                1800,
                600,
            )
            .expect("valid platform admin role"),
            RoleSpec::super_operator(),
        ])
        .expect("valid role catalog");

        let mut role_folio_index = RoleFolioIndex::new();
        let safe_anon_folios: BTreeSet<FolioId> = anonymous_folios
            .iter()
            .filter(|id| !matches!(**id, "folio:obs:ingress-admin" | "folio:platform:admin"))
            .filter_map(|id| FolioId::new(*id).ok())
            .collect();
        role_folio_index
            .set_anonymous_folios(safe_anon_folios, &folio_catalog)
            .expect("valid anonymous folios");

        role_folio_index
            .set_role_folios(
                viewer_id,
                BTreeSet::from([
                    FolioId::new("folio:system:status").expect("folio"),
                    FolioId::new("folio:obs:read").expect("folio"),
                    FolioId::new("folio:platform:read").expect("folio"),
                ]),
                &folio_catalog,
                &role_catalog,
            )
            .expect("valid viewer folios");
        role_folio_index
            .set_role_folios(
                ingress_admin_id,
                BTreeSet::from([
                    FolioId::new("folio:obs:ingress-admin").expect("folio"),
                    FolioId::new("folio:obs:read").expect("folio"),
                ]),
                &folio_catalog,
                &role_catalog,
            )
            .expect("valid ingress admin folios");
        role_folio_index
            .set_role_folios(
                platform_admin_id,
                BTreeSet::from([
                    FolioId::new("folio:platform:admin").expect("folio"),
                    FolioId::new("folio:system:status").expect("folio"),
                ]),
                &folio_catalog,
                &role_catalog,
            )
            .expect("valid platform admin folios");
        role_folio_index
            .set_role_folios(
                super_operator_id,
                BTreeSet::from(canonical_super_operator_folios()),
                &folio_catalog,
                &role_catalog,
            )
            .expect("valid super-operator folios");

        Self {
            state: RwLock::new(PolicyEngineState {
                folio_catalog,
                role_catalog,
                role_folio_index,
                edge_adapter,
                principals: HashMap::new(),
                service_token_override,
            }),
            introspection: introspection_cfg.map(IntrospectionRuntime::start),
        }
    }

    fn evaluate_at(
        &self,
        headers: &HeaderMap,
        permission: ObsPermission,
        now_ms: u64,
    ) -> Result<AuthContext, AuthRejection> {
        // 1. Service/Operator Bearer credential path (strict constant-time match, fail closed when unset)
        if headers.contains_key(header::AUTHORIZATION) {
            let state = self.state.read().map_err(|_| AuthRejection {
                message: "Unauthorized: auth state lock unavailable",
                realm: "mu-observe",
            })?;
            let presented = extract_bearer_token(headers).ok_or(AuthRejection {
                message: "Unauthorized: valid Bearer token required",
                realm: "mu-observe",
            })?;
            let expected = state
                .service_token_override
                .clone()
                .or_else(expected_service_token);

            let Some(exp) = expected else {
                return Err(AuthRejection {
                    message: "Unauthorized: service operator token not configured",
                    realm: "mu-observe",
                });
            };
            if presented.is_empty() || !constant_time_str_eq(presented, &exp) {
                return Err(AuthRejection {
                    message: "Unauthorized: invalid Bearer token",
                    realm: "mu-observe",
                });
            }

            let (principal, leases) =
                full_operator_principal_and_leases(&state.role_catalog, "operator-token", now_ms);

            return evaluate_policy_result(
                &state,
                &principal,
                &leases,
                permission,
                now_ms,
                Some("operator-token".to_string()),
            );
        }

        // 2. Trusted Edge Proxy (`X-Proxy-Secret` + `X-Forwarded-User`) verification via `mu-auth`
        let has_edge_headers = headers.contains_key(mu_auth::HEADER_FORWARDED_USER)
            || headers.contains_key(mu_auth::HEADER_PROXY_SECRET)
            || headers.contains_key(mu_auth::HEADER_FORWARDED_EMAIL);

        if has_edge_headers {
            let identity_opt = {
                let state = self.state.read().map_err(|_| AuthRejection {
                    message: "Unauthorized: auth state lock unavailable",
                    realm: "mu-observe",
                })?;
                let Some(ref edge_adapter) = state.edge_adapter else {
                    return Err(AuthRejection {
                        message: "Unauthorized: proxy trust boundary not configured",
                        realm: "mu-observe",
                    });
                };

                let mut header_pairs = Vec::with_capacity(headers.len());
                for (name, val) in headers {
                    let s = val.to_str().map_err(|_| AuthRejection {
                        message: "Unauthorized: malformed proxy header encoding",
                        realm: "mu-observe",
                    })?;
                    header_pairs.push((name.as_str(), s));
                }

                edge_adapter
                    .authenticate_header_iter(header_pairs, None)
                    .map_err(|_| AuthRejection {
                        message: "Unauthorized: invalid edge proxy authentication headers",
                        realm: "mu-observe",
                    })?
            };

            if let Some(identity) = identity_opt {
                if let Some(ref runtime) = self.introspection {
                    return runtime.evaluate_session(identity.login.as_str(), permission, now_ms);
                }

                let state = self.state.read().map_err(|_| AuthRejection {
                    message: "Unauthorized: auth state lock unavailable",
                    realm: "mu-observe",
                })?;
                let login_lower = identity.login.to_lowercase();
                let (principal, leases) = match state.principals.get(&login_lower) {
                    Some(binding) => (
                        Principal::Authenticated {
                            login: identity.login.as_str().to_string(),
                            passkey_count: binding.passkey_count,
                            bound_roles: binding.bound_roles.clone(),
                        },
                        binding.leases.clone(),
                    ),
                    None => (
                        Principal::Authenticated {
                            login: identity.login.as_str().to_string(),
                            passkey_count: 0,
                            bound_roles: BTreeSet::new(),
                        },
                        RoleLeases::default(),
                    ),
                };

                return evaluate_policy_result(
                    &state,
                    &principal,
                    &leases,
                    permission,
                    now_ms,
                    Some(identity.login.as_str().to_string()),
                );
            }
        }

        // 3. Anonymous visitor evaluated strictly against `RoleFolioIndex::anonymous_folios()`
        if permission.is_write_permission() {
            return Err(AuthRejection {
                message: "Unauthorized: authenticated folio required for control mutations",
                realm: "mu-observe",
            });
        }

        let state = self.state.read().map_err(|_| AuthRejection {
            message: "Unauthorized: auth state lock unavailable",
            realm: "mu-observe",
        })?;
        evaluate_policy_result(
            &state,
            &Principal::Anonymous,
            &RoleLeases::default(),
            permission,
            now_ms,
            None,
        )
    }
}

impl ObsAuthVerifier for MuAuthFolioVerifier {
    fn authorize(
        &self,
        headers: &HeaderMap,
        permission: ObsPermission,
    ) -> Result<AuthContext, AuthRejection> {
        self.evaluate_at(headers, permission, current_epoch_ms())
    }
}

fn evaluate_policy_result(
    state: &PolicyEngineState,
    principal: &Principal,
    leases: &RoleLeases,
    permission: ObsPermission,
    now_ms: u64,
    subject: Option<String>,
) -> Result<AuthContext, AuthRejection> {
    let eval = evaluate_session(
        &state.folio_catalog,
        &state.role_catalog,
        &state.role_folio_index,
        principal,
        leases,
        now_ms,
    )
    .map_err(|_| AuthRejection {
        message: "Unauthorized: folio session evaluation failed",
        realm: "mu-observe",
    })?;

    if eval.passkey_enrollment_required {
        return Err(AuthRejection {
            message: "Unauthorized: Passkey enrollment required before accessing subsystem folios",
            realm: "mu-observe",
        });
    }

    if permission.is_write_permission() && eval.is_anonymous {
        return Err(AuthRejection {
            message: "Unauthorized: anonymous principals cannot perform write operations",
            realm: "mu-observe",
        });
    }

    let granted_policy_ok = match permission {
        ObsPermission::UnredactedRead => {
            let policy_names: BTreeSet<String> = eval
                .policies
                .iter()
                .map(|p| p.as_str().to_string())
                .collect();
            has_unredacted_read(&policy_names, POLICY_OBS_UNREDACTED_READ)
        }
        _ => eval.has_policy_str(permission.as_str()),
    };

    if !granted_policy_ok {
        return Err(AuthRejection {
            message: if permission.is_write_permission() {
                "Unauthorized: missing required administrative mu-auth folio"
            } else {
                "Unauthorized: missing required read mu-auth folio"
            },
            realm: if permission == ObsPermission::IngressWrite {
                "mu-ingress"
            } else {
                "mu-observe"
            },
        });
    }

    let folios = eval
        .active_folios
        .iter()
        .map(|f| f.as_str().to_string())
        .collect();
    let granted_policies = eval
        .policies
        .iter()
        .map(|p| p.as_str().to_string())
        .collect();

    Ok(AuthContext {
        authenticated: !eval.is_anonymous,
        is_anonymous: eval.is_anonymous,
        subject,
        folios,
        granted_policies,
    })
}

/// Evaluates an HTTP request against `verifier` for `permission`, returning a boxed `401` JSON
/// response with `Cache-Control: no-store` and `WWW-Authenticate` on failure.
pub fn authorize_http_request(
    verifier: &dyn ObsAuthVerifier,
    headers: &HeaderMap,
    permission: ObsPermission,
) -> Result<AuthContext, Box<Response>> {
    verifier.authorize(headers, permission).map_err(|rej| {
        let challenge = format!("Bearer realm=\"{}\"", rej.realm);
        Box::new(
            (
                StatusCode::UNAUTHORIZED,
                [
                    (header::CACHE_CONTROL, "no-store".to_string()),
                    (header::WWW_AUTHENTICATE, challenge),
                ],
                Json(json!({
                    "error": rej.message,
                    "status": 401,
                    "required_permission": permission.as_str(),
                })),
            )
                .into_response(),
        )
    })
}

/// Evaluates an HTTP request against `verifier` across a set of read `permissions`,
/// returning the first matching [`AuthContext`] or a fail-closed `401` response.
pub fn authorize_http_any_read(
    verifier: &dyn ObsAuthVerifier,
    headers: &HeaderMap,
    permissions: &[ObsPermission],
) -> Result<AuthContext, Box<Response>> {
    let mut last_err: Option<Box<Response>> = None;
    for &perm in permissions {
        if perm.is_write_permission() {
            continue;
        }
        match authorize_http_request(verifier, headers, perm) {
            Ok(ctx) => return Ok(ctx),
            Err(resp) => last_err = Some(resp),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        authorize_http_request(verifier, headers, ObsPermission::ProblemsRead)
            .err()
            .unwrap_or_else(|| {
                Box::new(
                    (
                        StatusCode::UNAUTHORIZED,
                        [(header::CACHE_CONTROL, "no-store".to_string())],
                        Json(json!({
                            "error": "Unauthorized: missing required read mu-auth folio",
                            "status": 401,
                        })),
                    )
                        .into_response(),
                )
            })
    }))
}

/// Extracts a trimmed `Bearer <token>` credential from an HTTP header map.
pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|val| {
            val.strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
        })
        .map(str::trim)
}

fn expected_service_token() -> Option<String> {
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
                "MU_OBSERVABLE_HUB_BEARER_TOKEN",
                "MU_OBSERVABLE_HUB_BEARER_TOKEN_FILE",
            ),
            (
                "MU_OBSERVABLE_BEARER_TOKEN",
                "MU_OBSERVABLE_BEARER_TOKEN_FILE",
            ),
            ("MUOBSERVE_BEARER_TOKEN", "MUOBSERVE_BEARER_TOKEN_FILE"),
        ])
    })
}

fn parse_anonymous_folio_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn current_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn full_operator_principal_and_leases(
    role_catalog: &RoleCatalog,
    login: &str,
    now_ms: u64,
) -> (Principal, RoleLeases) {
    let viewer = RoleId::new("viewer").expect("role");
    let ingress_admin = RoleId::new("ingress-admin").expect("role");
    let platform_admin = RoleId::new("platform-admin").expect("role");
    let bound_roles = BTreeSet::from([viewer, ingress_admin.clone(), platform_admin.clone()]);
    let principal = Principal::Authenticated {
        login: login.to_string(),
        passkey_count: 1,
        bound_roles,
    };
    let mut leases = RoleLeases::default();
    let _ = leases.enable_elective(role_catalog, &principal, &ingress_admin, true);
    let _ = leases.activate_timed(role_catalog, &principal, &platform_admin, now_ms, true);
    (principal, leases)
}

fn introspection_config_from_env() -> Option<IntrospectionClientConfig> {
    let introspection_url = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_AUTH_INTROSPECTION_URL",
        "MU_AUTH_INTROSPECTION_URL",
    ])?;

    let events_url = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_AUTH_EVENTS_URL",
        "MU_AUTH_EVENTS_URL",
    ]);

    let cache_ttl_ms = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_AUTH_CACHE_TTL_MS",
        "MU_AUTH_CACHE_TTL_MS",
    ])
    .and_then(|v| v.parse::<u64>().ok())
    .unwrap_or(DEFAULT_INTROSPECTION_CACHE_TTL_MS);

    let (default_ca, default_cert, default_key) = crate::config::resolve_tls_paths();
    let ca_path = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_MTLS_CA",
        "MU_AUTH_MTLS_CA",
        "MU_OBSERVABLE_HUB_CA_CERT",
        "MU_OBSERVABLE_HUB_TLS_CA",
        "MU_OBSERVABLE_CA_CERT",
        "MUOBSERVE_CA_CERT",
        "MUOBSERVE_TLS_CA",
    ])
    .map(std::path::PathBuf::from)
    .unwrap_or(default_ca);

    let cert_path = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_MTLS_CERT",
        "MU_AUTH_MTLS_CERT",
        "MU_OBSERVABLE_HUB_CLIENT_CERT",
        "MU_OBSERVABLE_HUB_SERVER_CERT",
        "MU_OBSERVABLE_SERVER_CERT",
        "MUOBSERVE_SERVER_CERT",
    ])
    .map(std::path::PathBuf::from)
    .unwrap_or(default_cert);

    let key_path = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_MTLS_KEY",
        "MU_AUTH_MTLS_KEY",
        "MU_OBSERVABLE_HUB_CLIENT_KEY",
        "MU_OBSERVABLE_HUB_SERVER_KEY",
        "MU_OBSERVABLE_SERVER_KEY",
        "MUOBSERVE_SERVER_KEY",
    ])
    .map(std::path::PathBuf::from)
    .unwrap_or(default_key);

    Some(IntrospectionClientConfig {
        introspection_url,
        events_url,
        ca_cert_pem: std::fs::read_to_string(&ca_path).ok(),
        client_cert_pem: std::fs::read_to_string(&cert_path).ok(),
        client_key_pem: std::fs::read_to_string(&key_path).ok(),
        cache_ttl_ms,
    })
}

fn parse_introspection_endpoint(
    raw_url: &str,
    keep_explicit_path: bool,
) -> Result<ParsedEndpoint, String> {
    let trimmed = raw_url.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Unsupported introspection URL scheme".to_string());
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("Empty host in introspection URL".to_string());
    }

    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner
            .find(']')
            .ok_or_else(|| "Malformed IPv6 host".to_string())?;
        let h = &inner[..end];
        let rem = &inner[end + 1..];
        let p = if let Some(p_str) = rem.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| "Invalid port".to_string())?
        } else if rem.is_empty() {
            if is_https {
                443
            } else {
                80
            }
        } else {
            return Err("Malformed IPv6 authority".to_string());
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| "Invalid port".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };

    let explicit_path = if keep_explicit_path && !raw_path.is_empty() && raw_path != "/" {
        Some(raw_path.to_string())
    } else {
        None
    };

    let mut base_path = raw_path.trim_end_matches('/').to_string();
    for suffix in ["/internal/auth/v1/sessions", "/internal/auth/v1"] {
        if let Some(prefix) = base_path.strip_suffix(suffix) {
            base_path = prefix.trim_end_matches('/').to_string();
            break;
        }
    }

    Ok(ParsedEndpoint {
        is_https,
        host,
        port,
        base_path,
        explicit_path,
    })
}

fn build_mtls_client_config(
    ca_pem: Option<&str>,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, String> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let ca_str = ca_pem.ok_or_else(|| "Missing mTLS CA certificate PEM".to_string())?;
    let mut ca_cursor = Cursor::new(ca_str.as_bytes());
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut ca_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse mTLS CA PEM: {e}"))?;
    if ca_certs.is_empty() {
        return Err("mTLS CA PEM contains no certificates".to_string());
    }

    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| format!("Failed to add mTLS CA cert: {e}"))?;
    }

    let cert_str = client_cert_pem.ok_or_else(|| "Missing mTLS client certificate".to_string())?;
    let mut cert_cursor = Cursor::new(cert_str.as_bytes());
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut cert_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed to parse mTLS client cert PEM: {e}"))?;
    if client_certs.is_empty() {
        return Err("mTLS client certificate PEM is empty".to_string());
    }

    let key_str = client_key_pem.ok_or_else(|| "Missing mTLS client key".to_string())?;
    let mut key_cursor = Cursor::new(key_str.as_bytes());
    let client_key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_reader(&mut key_cursor)
        .map_err(|e| format!("Failed to parse mTLS client key PEM: {e}"))?;

    let cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("Failed to build mTLS ClientConfig: {e}"))?;

    Ok(Arc::new(cfg))
}

fn connect_blocking_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}:{port}: {e}"))?;
    let addr = addrs
        .next()
        .ok_or_else(|| format!("No socket addresses resolved for {host}:{port}"))?;
    let stream = TcpStream::connect_timeout(&addr, INTROSPECTION_IO_TIMEOUT)
        .map_err(|e| format!("TCP connect failed to {host}:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(INTROSPECTION_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(INTROSPECTION_IO_TIMEOUT));
    Ok(stream)
}

fn fetch_session_blocking(
    endpoint: &ParsedEndpoint,
    tls_cfg: Option<&Arc<ClientConfig>>,
    login: &str,
) -> Result<SessionIntrospectionResponse, String> {
    let path = endpoint.session_path(login)?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        endpoint.host_header()
    );

    let tcp = connect_blocking_tcp(&endpoint.host, endpoint.port)?;
    let raw_bytes = if endpoint.is_https {
        let cfg = tls_cfg.ok_or_else(|| "Missing mTLS client config".to_string())?;
        let server_name = ServerName::try_from(endpoint.host.clone())
            .map_err(|e| format!("Invalid TLS server name '{}': {e}", endpoint.host))?;
        let conn = ClientConnection::new(Arc::clone(cfg), server_name)
            .map_err(|e| format!("TLS client init failed: {e}"))?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("mTLS write failed: {e}"))?;
        tls_stream
            .flush()
            .map_err(|e| format!("mTLS flush failed: {e}"))?;
        read_bounded_http_response(&mut tls_stream)?
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("HTTP write failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("HTTP flush failed: {e}"))?;
        read_bounded_http_response(&mut stream)?
    };

    let (status, body) = parse_http_response(&raw_bytes)?;
    if status != 200 {
        return Err(format!("Introspection endpoint returned HTTP {status}"));
    }
    serde_json::from_slice::<SessionIntrospectionResponse>(&body)
        .map_err(|e| format!("Malformed SessionIntrospectionResponse JSON: {e}"))
}

fn read_bounded_http_response(reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_INTROSPECTION_RESPONSE_BYTES {
                    return Err("Introspection response exceeded size bound".to_string());
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end_idx) = find_http_body_complete(&buf) {
                    buf.truncate(end_idx);
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Introspection read failed: {e}")),
        }
    }
    Ok(buf)
}

fn find_http_body_complete(raw: &[u8]) -> Option<usize> {
    let hdr_end = find_subsequence(raw, b"\r\n\r\n")?;
    let body_start = hdr_end + 4;
    let headers_str = std::str::from_utf8(&raw[..hdr_end]).ok()?;
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(len) = v.trim().parse::<usize>() {
                    if raw.len() >= body_start + len {
                        return Some(body_start + len);
                    }
                }
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
                && raw[body_start..].ends_with(b"0\r\n\r\n")
            {
                return Some(raw.len());
            }
        }
    }
    None
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let hdr_end =
        find_subsequence(raw, b"\r\n\r\n").ok_or_else(|| "Incomplete HTTP response".to_string())?;
    let header_block =
        std::str::from_utf8(&raw[..hdr_end]).map_err(|_| "Non-UTF8 HTTP headers".to_string())?;
    let mut lines = header_block.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "Missing HTTP status line".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Malformed HTTP status line".to_string())?;

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }

    let raw_body = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else if let Some(len) = content_len {
        if raw_body.len() < len {
            return Err("Truncated HTTP body".to_string());
        }
        raw_body[..len].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok((status, body))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = find_subsequence(input, b"\r\n")
            .ok_or_else(|| "Malformed chunked length line".to_string())?;
        let size_hex = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "Non-UTF8 chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "Invalid hex chunk size".to_string())?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("Truncated chunked payload".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn run_sse_invalidation_loop(
    endpoint: ParsedEndpoint,
    tls_cfg: Option<Arc<ClientConfig>>,
    cache: Arc<RwLock<HashMap<String, CachedSessionEntry>>>,
    stop_flag: Arc<AtomicBool>,
) {
    let path = endpoint.events_path();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n",
        endpoint.host_header()
    );

    while !stop_flag.load(Ordering::Acquire) {
        if let Ok(tcp) = connect_blocking_tcp(&endpoint.host, endpoint.port) {
            let _ = tcp.set_read_timeout(Some(SSE_READ_POLL_TIMEOUT));
            if endpoint.is_https {
                if let Some(ref cfg) = tls_cfg {
                    if let Ok(server_name) = ServerName::try_from(endpoint.host.clone()) {
                        if let Ok(conn) = ClientConnection::new(Arc::clone(cfg), server_name) {
                            let mut tls_stream = StreamOwned::new(conn, tcp);
                            if tls_stream.write_all(req.as_bytes()).is_ok()
                                && tls_stream.flush().is_ok()
                            {
                                consume_sse_stream(&mut tls_stream, &cache, &stop_flag);
                            }
                        }
                    }
                }
            } else {
                let mut stream = tcp;
                if stream.write_all(req.as_bytes()).is_ok() && stream.flush().is_ok() {
                    consume_sse_stream(&mut stream, &cache, &stop_flag);
                }
            }
        }

        for _ in 0..5 {
            if stop_flag.load(Ordering::Acquire) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn consume_sse_stream(
    reader: &mut impl Read,
    cache: &Arc<RwLock<HashMap<String, CachedSessionEntry>>>,
    stop_flag: &Arc<AtomicBool>,
) {
    enum ChunkState {
        SizeLine,
        Data(usize),
        DataCrlf,
        Done,
    }

    let mut raw_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut sse_bytes: Vec<u8> = Vec::with_capacity(2048);
    let mut headers_done = false;
    let mut is_chunked = false;
    let mut chunk_state = ChunkState::SizeLine;
    let mut data_lines: Vec<String> = Vec::new();
    let mut chunk = [0u8; 1024];

    while !stop_flag.load(Ordering::Acquire) {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw_buf.extend_from_slice(&chunk[..n]);
                if !headers_done {
                    if let Some(hdr_end) = find_subsequence(&raw_buf, b"\r\n\r\n") {
                        let Ok(hdr_str) = std::str::from_utf8(&raw_buf[..hdr_end]) else {
                            break;
                        };
                        let status_ok = hdr_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .is_some_and(|code| code == "200");
                        if !status_ok {
                            break;
                        }
                        is_chunked = hdr_str.lines().skip(1).any(|line| {
                            line.split_once(':').is_some_and(|(k, v)| {
                                k.trim().eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                            })
                        });
                        raw_buf.drain(..hdr_end + 4);
                        headers_done = true;
                    } else if raw_buf.len() > 16_384 {
                        break;
                    } else {
                        continue;
                    }
                }

                if is_chunked {
                    loop {
                        match chunk_state {
                            ChunkState::SizeLine => {
                                let Some(crlf) = find_subsequence(&raw_buf, b"\r\n") else {
                                    break;
                                };
                                let size_hex = String::from_utf8_lossy(&raw_buf[..crlf])
                                    .split(';')
                                    .next()
                                    .unwrap_or("")
                                    .trim()
                                    .to_string();
                                raw_buf.drain(..crlf + 2);
                                let Ok(size) = usize::from_str_radix(&size_hex, 16) else {
                                    chunk_state = ChunkState::Done;
                                    break;
                                };
                                if size == 0 {
                                    chunk_state = ChunkState::Done;
                                    break;
                                }
                                chunk_state = ChunkState::Data(size);
                            }
                            ChunkState::Data(rem) => {
                                if raw_buf.is_empty() {
                                    break;
                                }
                                let take = rem.min(raw_buf.len());
                                sse_bytes.extend_from_slice(&raw_buf[..take]);
                                raw_buf.drain(..take);
                                if take == rem {
                                    chunk_state = ChunkState::DataCrlf;
                                } else {
                                    chunk_state = ChunkState::Data(rem - take);
                                }
                            }
                            ChunkState::DataCrlf => {
                                if raw_buf.len() < 2 {
                                    break;
                                }
                                raw_buf.drain(..2);
                                chunk_state = ChunkState::SizeLine;
                            }
                            ChunkState::Done => break,
                        }
                    }
                    if matches!(chunk_state, ChunkState::Done) {
                        break;
                    }
                } else {
                    sse_bytes.append(&mut raw_buf);
                }

                while let Some(nl_pos) = sse_bytes.iter().position(|&b| b == b'\n') {
                    let raw_line: Vec<u8> = sse_bytes.drain(..=nl_pos).collect();
                    let line = String::from_utf8_lossy(&raw_line)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    if line.is_empty() {
                        if !data_lines.is_empty() {
                            let joined = data_lines.join("\n");
                            data_lines.clear();
                            if let Ok(ev) =
                                serde_json::from_str::<SessionInvalidationEvent>(&joined)
                            {
                                if let Ok(mut guard) = cache.write() {
                                    let target = ev.login.trim();
                                    if target == "*" {
                                        guard.clear();
                                    } else if !target.is_empty() {
                                        guard.remove(&target.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                    } else if let Some(data) = line.strip_prefix("data:") {
                        data_lines.push(data.trim_start().to_string());
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_locked_down_verifier_denies_all_anonymous_and_writes() {
        let verifier = MuAuthFolioVerifier::locked_down(Some("proxy-secret-val"));
        let empty = HeaderMap::new();

        for perm in [
            ObsPermission::SystemStatusRead,
            ObsPermission::SmartscapeRead,
            ObsPermission::ProblemsRead,
            ObsPermission::LogsRead,
            ObsPermission::IngressWrite,
            ObsPermission::PlatformMaintenanceWrite,
        ] {
            assert!(
                verifier.authorize(&empty, perm).is_err(),
                "locked-down verifier must reject anonymous {perm:?}"
            );
        }
    }

    #[test]
    fn test_public_status_only_exposes_redacted_status_and_blocks_obs_and_writes() {
        let verifier = MuAuthFolioVerifier::public_status_only(Some("proxy-secret-val"));
        let empty = HeaderMap::new();

        let status_ctx = verifier
            .authorize(&empty, ObsPermission::SystemStatusRead)
            .expect("anonymous system:status.read permitted");
        assert!(status_ctx.is_anonymous);
        assert!(!status_ctx.can_read_full_observability());

        assert!(verifier
            .authorize(&empty, ObsPermission::ProblemsRead)
            .is_err());
        assert!(verifier.authorize(&empty, ObsPermission::LogsRead).is_err());
        assert!(verifier
            .authorize(&empty, ObsPermission::IngressWrite)
            .is_err());
        assert!(verifier
            .authorize(&empty, ObsPermission::PlatformMaintenanceWrite)
            .is_err());
    }

    #[test]
    fn test_edge_proxy_folios_passkey_gate_and_timed_lease_expiry() {
        let verifier = MuAuthFolioVerifier::locked_down(Some("edge-secret-123"));
        let t0 = 1_700_000_000_000u64;

        // Unenrolled Passkey user (`passkey_count == 0`) fails closed even with valid proxy secret
        verifier.bind_principal(
            "alice",
            0,
            &["viewer", "platform-admin"],
            RoleLeases::default(),
        );
        let mut alice_headers = HeaderMap::new();
        alice_headers.insert(
            "x-proxy-secret",
            HeaderValue::from_static("edge-secret-123"),
        );
        alice_headers.insert("x-forwarded-user", HeaderValue::from_static("alice"));
        assert!(verifier
            .evaluate_at(&alice_headers, ObsPermission::SystemStatusRead, t0)
            .is_err());

        // Spoofed header without valid proxy secret is rejected
        verifier.bind_principal(
            "bob",
            1,
            &["viewer", "ingress-admin", "platform-admin"],
            RoleLeases::default(),
        );
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-proxy-secret", HeaderValue::from_static("wrong-secret"));
        spoofed.insert("x-forwarded-user", HeaderValue::from_static("bob"));
        assert!(verifier
            .evaluate_at(&spoofed, ObsPermission::ProblemsRead, t0)
            .is_err());

        // Valid Passkey user `bob` gets baseline `viewer` (`obs:*.read`, `system:status.read`),
        // NOT `ingress.write` / `maintenance.write` until roles are explicitly activated
        let mut bob_headers = HeaderMap::new();
        bob_headers.insert(
            "x-proxy-secret",
            HeaderValue::from_static("edge-secret-123"),
        );
        bob_headers.insert("x-forwarded-user", HeaderValue::from_static("bob"));
        let read_ctx = verifier
            .evaluate_at(&bob_headers, ObsPermission::ProblemsRead, t0)
            .expect("baseline viewer reads problems");
        assert!(read_ctx.can_read_full_observability());
        assert!(verifier
            .evaluate_at(&bob_headers, ObsPermission::IngressWrite, t0)
            .is_err());
        assert!(verifier
            .evaluate_at(&bob_headers, ObsPermission::PlatformMaintenanceWrite, t0)
            .is_err());

        // Enable elective `ingress-admin` and timed Passkey `platform-admin` at t0
        verifier
            .enable_elective_role("bob", "ingress-admin")
            .expect("enable elective ingress-admin");
        verifier
            .activate_timed_role("bob", "platform-admin", true, t0)
            .expect("activate timed platform-admin");

        assert!(verifier
            .evaluate_at(&bob_headers, ObsPermission::IngressWrite, t0 + 10_000)
            .is_ok());
        assert!(verifier
            .evaluate_at(
                &bob_headers,
                ObsPermission::PlatformMaintenanceWrite,
                t0 + 10_000,
            )
            .is_ok());

        // After idle TTL (600s) expires without activity, timed `platform:maintenance.write` fails closed!
        assert!(verifier
            .evaluate_at(
                &bob_headers,
                ObsPermission::PlatformMaintenanceWrite,
                t0 + 601_000,
            )
            .is_err());
    }

    #[test]
    fn test_malformed_bearer_token_fails_closed() {
        let verifier = MuAuthFolioVerifier::with_anonymous_policy(true, true);
        verifier.set_service_token_for_test(Some("valid-service-secret"));

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert!(verifier
            .authorize(&bad_headers, ObsPermission::SystemStatusRead)
            .is_err());

        let mut empty_bearer = HeaderMap::new();
        empty_bearer.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert!(verifier
            .authorize(&empty_bearer, ObsPermission::SystemStatusRead)
            .is_err());

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer valid-service-secret"),
        );
        assert!(verifier
            .authorize(&ok_headers, ObsPermission::PlatformMaintenanceWrite)
            .is_ok());
        assert!(verifier
            .authorize(&ok_headers, ObsPermission::IngressWrite)
            .is_ok());
    }

    #[test]
    fn test_super_operator_grants_all_obs_permissions_and_supports_single_last_2m_renewal() {
        let verifier = MuAuthFolioVerifier::locked_down(Some("edge-secret-123"));
        let t0 = 1_000_000_u64;
        verifier.bind_principal(
            "alice",
            1,
            &["viewer", SUPER_OPERATOR_ROLE_ID],
            RoleLeases::default(),
        );
        let mut alice_headers = HeaderMap::new();
        alice_headers.insert(
            "x-proxy-secret",
            HeaderValue::from_static("edge-secret-123"),
        );
        alice_headers.insert("x-forwarded-user", HeaderValue::from_static("alice"));

        // Activation requires Passkey step-up confirmation.
        assert!(matches!(
            verifier.activate_timed_role("alice", SUPER_OPERATOR_ROLE_ID, false, t0),
            Err(FolioError::StepUpRequired { .. })
        ));
        let initial = verifier
            .activate_timed_role("alice", SUPER_OPERATOR_ROLE_ID, true, t0)
            .expect("passkey activates super-operator");
        assert_eq!(initial.hard_expires_at_ms, t0 + 900_000);
        assert_eq!(initial.idle_expires_at_ms, t0 + 120_000);

        assert!(verifier
            .evaluate_at(&alice_headers, ObsPermission::IngressWrite, t0 + 1_000)
            .is_ok());
        assert!(verifier
            .evaluate_at(
                &alice_headers,
                ObsPermission::PlatformMaintenanceWrite,
                t0 + 1_000,
            )
            .is_ok());

        for offset in [
            90_000, 180_000, 270_000, 360_000, 450_000, 540_000, 630_000, 720_000, 779_000,
        ] {
            verifier.record_activity("alice", t0 + offset);
        }
        assert!(matches!(
            verifier.renew_timed_role("alice", SUPER_OPERATOR_ROLE_ID, true, t0 + 779_000),
            Err(FolioError::RenewalWindowNotReached { .. })
        ));
        assert!(matches!(
            verifier.renew_timed_role("alice", SUPER_OPERATOR_ROLE_ID, false, t0 + 780_000),
            Err(FolioError::StepUpRequired { .. })
        ));
        let renewed = verifier
            .renew_timed_role("alice", SUPER_OPERATOR_ROLE_ID, true, t0 + 780_000)
            .expect("single last-2m Passkey renewal succeeds");
        assert_eq!(renewed.hard_expires_at_ms, t0 + 1_800_000);
        verifier.record_activity("alice", t0 + 880_000);
        verifier.record_activity("alice", t0 + 920_000);
        assert!(verifier
            .evaluate_at(
                &alice_headers,
                ObsPermission::PlatformMaintenanceWrite,
                t0 + 920_000,
            )
            .is_ok());
        assert!(matches!(
            verifier.renew_timed_role("alice", SUPER_OPERATOR_ROLE_ID, true, t0 + 920_000),
            Err(FolioError::RenewalLimitReached { .. })
        ));
        assert!(verifier
            .evaluate_at(
                &alice_headers,
                ObsPermission::PlatformMaintenanceWrite,
                t0 + 1_040_000,
            )
            .is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_canonical_hub_auth_env_precedence() {
        static AUTH_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = AUTH_ENV_LOCK.lock().expect("auth env lock");
        let keys = [
            "MU_OBSERVABLE_HUB_PROXY_SECRET",
            "MU_OBSERVABLE_HUB_PROXY_SECRET_FILE",
            "MU_OBSERVABLE_PROXY_SECRET",
            "MU_OBSERVABLE_PROXY_SECRET_FILE",
            "MUOBSERVE_PROXY_SECRET",
            "MUOBSERVE_PROXY_SECRET_FILE",
            "MU_OBSERVABLE_HUB_ANONYMOUS_FOLIOS",
            "MU_OBSERVABLE_ANONYMOUS_FOLIOS",
            "MUOBSERVE_ANONYMOUS_FOLIOS",
            "MU_OBSERVABLE_HUB_INGRESS_ADMIN_TOKEN",
            "MU_OBSERVABLE_HUB_INGRESS_ADMIN_TOKEN_FILE",
            "MUOBSERVE_INGRESS_ADMIN_TOKEN",
            "MUOBSERVE_INGRESS_ADMIN_TOKEN_FILE",
            "MU_OBSERVABLE_HUB_AUTH_INTROSPECTION_URL",
            "MU_AUTH_INTROSPECTION_URL",
        ];
        let saved: Vec<(&str, Option<String>)> =
            keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        for k in keys {
            std::env::remove_var(k);
        }

        std::env::set_var("MUOBSERVE_PROXY_SECRET", "legacy-edge-secret");
        std::env::set_var("MU_OBSERVABLE_HUB_PROXY_SECRET", "hub-edge-secret");
        std::env::set_var("MUOBSERVE_ANONYMOUS_FOLIOS", "folio:obs:read");
        std::env::set_var("MU_OBSERVABLE_HUB_ANONYMOUS_FOLIOS", "folio:system:status");
        std::env::set_var("MUOBSERVE_INGRESS_ADMIN_TOKEN", "legacy-admin");
        std::env::set_var("MU_OBSERVABLE_HUB_INGRESS_ADMIN_TOKEN", "hub-admin");

        let verifier = MuAuthFolioVerifier::from_env();
        let empty = HeaderMap::new();
        assert!(verifier
            .authorize(&empty, ObsPermission::SystemStatusRead)
            .is_ok());
        assert!(verifier
            .authorize(&empty, ObsPermission::ProblemsRead)
            .is_err());

        let mut bearer = HeaderMap::new();
        bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer hub-admin"),
        );
        assert!(verifier
            .authorize(&bearer, ObsPermission::IngressWrite)
            .is_ok());

        let mut legacy_bearer = HeaderMap::new();
        legacy_bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer legacy-admin"),
        );
        assert!(verifier
            .authorize(&legacy_bearer, ObsPermission::IngressWrite)
            .is_err());

        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn test_unredacted_read_permission_and_wildcard_policy() {
        let verifier = MuAuthFolioVerifier::public_status_only(Some("edge-secret-unredacted"));
        let empty = HeaderMap::new();

        // Anonymous visitor never receives obs:unredacted.read
        let anon_status = verifier
            .authorize(&empty, ObsPermission::SystemStatusRead)
            .expect("anonymous status allowed");
        assert!(!anon_status.has_unredacted_read());
        assert!(verifier
            .authorize(&empty, ObsPermission::UnredactedRead)
            .is_err());

        // Baseline viewer receives obs:logs.read, NOT obs:unredacted.read
        verifier.bind_principal(
            "viewer-user",
            1,
            &["viewer", SUPER_OPERATOR_ROLE_ID],
            RoleLeases::default(),
        );
        let mut viewer_headers = HeaderMap::new();
        viewer_headers.insert(
            "x-proxy-secret",
            HeaderValue::from_static("edge-secret-unredacted"),
        );
        viewer_headers.insert("x-forwarded-user", HeaderValue::from_static("viewer-user"));

        let t0 = 1_700_000_000_000u64;
        let baseline_ctx = verifier
            .evaluate_at(&viewer_headers, ObsPermission::LogsRead, t0)
            .expect("baseline viewer can read logs");
        assert!(!baseline_ctx.has_unredacted_read());
        assert!(verifier
            .evaluate_at(&viewer_headers, ObsPermission::UnredactedRead, t0)
            .is_err());

        // Activating super-operator grants obs:unredacted.read (via folio:obs:unredacted)
        verifier
            .activate_timed_role("viewer-user", SUPER_OPERATOR_ROLE_ID, true, t0)
            .expect("super-operator activated");
        let super_ctx = verifier
            .evaluate_at(&viewer_headers, ObsPermission::UnredactedRead, t0 + 1_000)
            .expect("super-operator grants obs:unredacted.read");
        assert!(super_ctx.has_unredacted_read());

        // Direct system:unredacted.read wildcard on AuthContext also grants unredacted access
        let sys_ctx = AuthContext {
            authenticated: true,
            is_anonymous: false,
            subject: Some("sys-op".into()),
            folios: vec!["folio:system:unredacted".into()],
            granted_policies: vec![POLICY_SYSTEM_UNREDACTED_READ.into()],
        };
        assert!(sys_ctx.has_unredacted_read());
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_mtls_introspection_cache_hit_sse_invalidation_and_revocation_fail_closed() {
        use std::net::TcpListener as StdTcpListener;
        use std::sync::atomic::AtomicUsize;

        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::server::WebPkiClientVerifier;
        use rustls::ServerConfig;

        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }

        // 1. Generate synthetic step-ca PKI (CA, localhost server cert, client cert)
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cli_params =
            CertificateParams::new(vec!["node-a.example.invalid".to_string()]).unwrap();
        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap();
        let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .unwrap();
        let server_cfg = Arc::new(
            ServerConfig::builder()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(
                    vec![CertificateDer::from(srv_cert.der().to_vec())],
                    PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap(),
                )
                .unwrap(),
        );

        #[derive(Clone)]
        struct MockState {
            session: SessionIntrospectionResponse,
            status: u16,
        }

        let shared_state = Arc::new(RwLock::new(MockState {
            session: SessionIntrospectionResponse {
                principal: "alice".into(),
                active_roles: BTreeSet::from(["viewer".into()]),
                active_policies: BTreeSet::from([
                    "system:status.read".into(),
                    "obs:logs.read".into(),
                ]),
                issued_at_ms: 1_700_000_000_000,
                expires_at_ms: None,
                revoked: false,
            },
            status: 200,
        }));
        let session_hits = Arc::new(AtomicUsize::new(0));
        let (sse_tx, _) = tokio::sync::broadcast::channel::<String>(16);

        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(false).unwrap();
        let server_stop = Arc::new(AtomicBool::new(false));
        let _ = listener.set_nonblocking(true);

        let srv_state = Arc::clone(&shared_state);
        let srv_hits = Arc::clone(&session_hits);
        let srv_sse_tx = sse_tx.clone();
        let srv_stop = Arc::clone(&server_stop);
        let srv_thread = std::thread::spawn(move || {
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                        let cfg = Arc::clone(&server_cfg);
                        let st = Arc::clone(&srv_state);
                        let hits = Arc::clone(&srv_hits);
                        let mut rx = srv_sse_tx.subscribe();
                        let stop = Arc::clone(&srv_stop);
                        std::thread::spawn(move || {
                            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = rustls::StreamOwned::new(conn, tcp);
                            let mut req_buf = [0u8; 2048];
                            let Ok(n) = tls.read(&mut req_buf) else {
                                return;
                            };
                            let req_str = String::from_utf8_lossy(&req_buf[..n]);
                            let first_line = req_str.lines().next().unwrap_or("");
                            if first_line.starts_with("GET /internal/auth/v1/events ") {
                                let _ = tls.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n",
                                );
                                let _ = tls.flush();
                                while !stop.load(Ordering::Acquire) {
                                    match rx.try_recv() {
                                        Ok(payload) => {
                                            let frame = format!(
                                                "event: session_invalidated\ndata: {payload}\n\n"
                                            );
                                            if tls.write_all(frame.as_bytes()).is_err()
                                                || tls.flush().is_err()
                                            {
                                                break;
                                            }
                                        }
                                        Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                                            std::thread::sleep(Duration::from_millis(20));
                                        }
                                        Err(_) => break,
                                    }
                                }
                            } else if first_line
                                .starts_with("GET /internal/auth/v1/sessions/alice ")
                            {
                                hits.fetch_add(1, Ordering::SeqCst);
                                let guard = st.read().unwrap();
                                if guard.status == 200 {
                                    let body = serde_json::to_string(&guard.session).unwrap();
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        body.len(),
                                        body
                                    );
                                    let _ = tls.write_all(resp.as_bytes());
                                } else {
                                    let _ = tls.write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                }
                                let _ = tls.flush();
                            } else {
                                let _ = tls.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                let _ = tls.flush();
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        let verifier = MuAuthFolioVerifier::with_mtls_introspection(
            Some("edge-secret-mtls"),
            &["folio:system:status"],
            IntrospectionClientConfig {
                introspection_url: format!("https://localhost:{port}"),
                events_url: None,
                ca_cert_pem: Some(ca_cert.pem()),
                client_cert_pem: Some(cli_cert.pem()),
                client_key_pem: Some(cli_key.serialize_pem()),
                cache_ttl_ms: 15_000,
            },
        );
        // Static binding must NOT bypass live introspection when introspection is enabled
        verifier.bind_principal(
            "alice",
            1,
            &["viewer", SUPER_OPERATOR_ROLE_ID],
            RoleLeases::default(),
        );

        let mut alice_headers = HeaderMap::new();
        alice_headers.insert(
            "x-proxy-secret",
            HeaderValue::from_static("edge-secret-mtls"),
        );
        alice_headers.insert("x-forwarded-user", HeaderValue::from_static("alice"));

        // 2. First authorize inside Tokio runtime -> hits mTLS server once, baseline viewer only
        let ctx1 = verifier
            .authorize(&alice_headers, ObsPermission::LogsRead)
            .expect("alice authorized for logs");
        assert!(!ctx1.has_unredacted_read());
        assert!(verifier
            .authorize(&alice_headers, ObsPermission::UnredactedRead)
            .is_err());
        assert_eq!(session_hits.load(Ordering::SeqCst), 1);

        // 3. Second call within TTL -> served from cache (hits remains 1)
        let ctx2 = verifier
            .authorize(&alice_headers, ObsPermission::LogsRead)
            .expect("alice cached logs read");
        assert!(!ctx2.has_unredacted_read());
        assert_eq!(session_hits.load(Ordering::SeqCst), 1);

        // 4. Elevate session on mock mu-ci-controller + emit SSE invalidation event
        {
            let mut guard = shared_state.write().unwrap();
            guard
                .session
                .active_policies
                .insert(POLICY_OBS_UNREDACTED_READ.into());
        }
        let inv_ev = SessionInvalidationEvent {
            login: "alice".into(),
            reason: "role_elevated".into(),
            effective_at_ms: current_epoch_ms(),
        };
        let _ = sse_tx.send(serde_json::to_string(&inv_ev).unwrap());

        // Wait up to 2s for background SSE invalidator to evict alice's cache entry
        let mut elevated = false;
        for _ in 0..40 {
            if let Ok(ctx) = verifier.authorize(&alice_headers, ObsPermission::UnredactedRead) {
                if ctx.has_unredacted_read() {
                    elevated = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            elevated,
            "SSE invalidation should refresh alice session to obs:unredacted.read"
        );
        assert!(session_hits.load(Ordering::SeqCst) >= 2);

        // 5. system:unredacted.read wildcard also grants ObsPermission::UnredactedRead
        {
            let mut guard = shared_state.write().unwrap();
            guard
                .session
                .active_policies
                .remove(POLICY_OBS_UNREDACTED_READ);
            guard
                .session
                .active_policies
                .insert(POLICY_SYSTEM_UNREDACTED_READ.into());
        }
        verifier.invalidate_cached_session("alice");
        let sys_ctx = verifier
            .authorize(&alice_headers, ObsPermission::UnredactedRead)
            .expect("system:unredacted.read grants UnredactedRead");
        assert!(sys_ctx.has_unredacted_read());

        // 6. Revoked principal fails closed immediately upon invalidation/re-fetch
        {
            let mut guard = shared_state.write().unwrap();
            guard.session.revoked = true;
        }
        let rev_ev = SessionInvalidationEvent {
            login: "alice".into(),
            reason: "revoked".into(),
            effective_at_ms: current_epoch_ms(),
        };
        let _ = sse_tx.send(serde_json::to_string(&rev_ev).unwrap());

        let mut revoked_denied = false;
        for _ in 0..40 {
            if verifier
                .authorize(&alice_headers, ObsPermission::LogsRead)
                .is_err()
            {
                revoked_denied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(revoked_denied, "revoked session must fail closed");

        // 7. 404 / unreachable introspection server fails closed
        {
            let mut guard = shared_state.write().unwrap();
            guard.status = 404;
        }
        verifier.invalidate_cached_session("alice");
        assert!(verifier
            .authorize(&alice_headers, ObsPermission::LogsRead)
            .is_err());

        drop(verifier);
        server_stop.store(true, Ordering::Release);
        let _ = srv_thread.join();
    }
}
