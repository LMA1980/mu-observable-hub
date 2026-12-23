use std::ffi::OsString;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use mu_ci_isolation::{
    apply_daemon_self_sandbox, detect_host_mac_posture, DaemonSandboxReport, DaemonSandboxSpec,
    EffectiveSandboxPolicy, IsolationBackend, KernelSandbox, LandlockRuleBuilder,
    NetworkEgressMode, SandboxBackendKind, SandboxExecutionPlan,
};
use mu_observable_ipc::{
    create_fory_registry, decode_benchmark_run_batch, decode_cad_dfm_batch, decode_log_batch,
    decode_logbert_anomaly_batch, decode_media_provenance_batch, decode_metric_batch,
    decode_span_batch, decode_test_run_batch, decode_ux_qoe_batch, read_frame, write_frame,
    ControlRpcEnvelope, DeterministicSecretRedactor, IpcError, IpcHeader,
    QueryBranchSnapshotsResponse, QueryJobsHistoryResponse, QuerySubmoduleSnapshotsResponse,
    UpsertJobRecordResponse, WalBatchAck, MSG_TYPE_ARROW_BENCH_RUNS, MSG_TYPE_ARROW_CAD_DFM,
    MSG_TYPE_ARROW_LOGBERT_ANOMALIES, MSG_TYPE_ARROW_MEDIA_PROVENANCE, MSG_TYPE_ARROW_OTEL_LOGS,
    MSG_TYPE_ARROW_OTEL_METRICS, MSG_TYPE_ARROW_OTEL_SPANS, MSG_TYPE_ARROW_TEST_RUNS,
    MSG_TYPE_ARROW_UX_QOE, MSG_TYPE_FORY_CONTROL, MSG_TYPE_WAL_ACK,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::*;

use crate::analytics::{evaluate_canary_slo, evaluate_qoe_slo, evaluate_regression_gate};
use crate::error::MuObserveError;
use crate::storage::hot_duckdb::HotDuckDbStore;

/// Alias for [`WalBatchAck`] returned to `MuObserve-collector` upon Arrow batch ingestion.
pub type CollectorBatchAck = WalBatchAck;

/// Alias constants matching both `MSG_TYPE_ARROW_LOGS` and `MSG_TYPE_ARROW_OTEL_LOGS` naming.
pub const MSG_TYPE_ARROW_LOGS: u16 = MSG_TYPE_ARROW_OTEL_LOGS;
/// Alias constant for `MSG_TYPE_ARROW_OTEL_SPANS`.
pub const MSG_TYPE_ARROW_SPANS: u16 = MSG_TYPE_ARROW_OTEL_SPANS;
/// Alias constant for `MSG_TYPE_ARROW_OTEL_METRICS`.
pub const MSG_TYPE_ARROW_METRICS: u16 = MSG_TYPE_ARROW_OTEL_METRICS;

/// Policy governing how client certificate Subject Alternative Names (SANs) are enforced
/// against `node_id` and `service_name` fields in ingested Arrow batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SanEnforcementPolicy {
    /// Rejects any batch whose `node_id` (or `service_name` when bound) does not match
    /// the authenticated client certificate SAN (`MuObserveError::SanViolation`).
    #[default]
    RejectMismatch,
    /// Overrides the batch's `node_id` (and `service_name` if present in the SAN) with the
    /// cryptographically verified client certificate SAN.
    OverrideWithCertSan,
}

/// Cryptographically verified node and optional service identity extracted from a `step-ca`
/// client certificate's DNS/URI Subject Alternative Names (SANs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanAttribution {
    pub raw_sans: Vec<String>,
    pub node_id: String,
    pub service_name: Option<String>,
}

/// Configuration for the `MuObserve` mTLS ingestion server and `MuIsolation` startup sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestServerConfig {
    pub san_policy: SanEnforcementPolicy,
    pub redact_on_ingest: bool,
    pub allowed_dns_suffix: Option<String>,
}

impl Default for IngestServerConfig {
    fn default() -> Self {
        Self {
            san_policy: SanEnforcementPolicy::RejectMismatch,
            redact_on_ingest: true,
            allowed_dns_suffix: None,
        }
    }
}

/// Extracts all DNS and URI Subject Alternative Names (SANs) from a DER-encoded X.509 certificate.
pub fn extract_cert_sans(cert_der: &[u8]) -> Result<Vec<String>, MuObserveError> {
    if cert_der.is_empty() {
        return Err(MuObserveError::Tls(
            "Empty client certificate DER bytes".into(),
        ));
    }
    let (_, x509) = X509Certificate::from_der(cert_der)
        .map_err(|e| MuObserveError::Tls(format!("Failed to parse X.509 DER certificate: {e}")))?;

    let mut sans = Vec::new();
    for ext in x509.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for general_name in &san.general_names {
                match general_name {
                    GeneralName::DNSName(dns) => sans.push((*dns).to_string()),
                    GeneralName::URI(uri) => sans.push((*uri).to_string()),
                    GeneralName::RFC822Name(rfc) => sans.push((*rfc).to_string()),
                    _ => {}
                }
            }
        }
    }

    if sans.is_empty() {
        return Err(MuObserveError::SanViolation(
            "Client certificate contains no DNS or URI SAN entries".into(),
        ));
    }
    Ok(sans)
}

/// Resolves a [`SanAttribution`] (`node_id` and optional `service_name`) from DER-encoded client
/// certificate bytes.
///
/// Supported SAN conventions:
/// - URI SAN: `spiffe://<trust-domain>/node/<node_id>/service/<service_name>` or `spiffe://<trust-domain>/<node_id>/<service_name>`
/// - DNS SAN: `<service_name>.<node_id>.<domain>` or `<node_id>.<domain>` or `<node_id>`
pub fn resolve_san_identity(
    cert_der: &[u8],
    allowed_dns_suffix: Option<&str>,
) -> Result<SanAttribution, MuObserveError> {
    let sans = extract_cert_sans(cert_der)?;
    resolve_san_identity_from_list(&sans, allowed_dns_suffix)
}

/// Returns `true` when `name` matches a canonical M9 platform service name or a legacy Phase 1
/// service alias.
#[must_use]
pub fn is_known_platform_service_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "mu-observable-sentinel"
            | "mu-observable-collector"
            | "mu-observable-hub"
            | "mu-registry"
            | "mu-ci-controller"
            | "mu-ci-worker"
            | "mu-cd-controller"
            | "mu-cd-agent"
            | "jero-manager"
            | "jero-engine"
            | "jero-kv-cache"
            | "jero-runner"
            | "musentinel"
            | "mu-sentinel"
            | "muregist"
            | "mu-regist"
            | "muobserve"
            | "muobserve-collector"
            | "muobservable-collector"
            | "actionrunner-controller"
            | "actionrunner-worker"
            | "actionrunner-rs"
            | "action-runner-controller"
            | "action-runner-worker"
            | "muconde-controller"
            | "muconde-agent"
            | "k3-manager"
            | "k3-engine"
            | "k3-kv"
            | "k3-kv-cache"
            | "k3-server"
            | "k3-diag"
            | "model-runner"
    )
}

/// Resolves a [`SanAttribution`] directly from a slice of SAN strings.
pub fn resolve_san_identity_from_list(
    sans: &[String],
    allowed_dns_suffix: Option<&str>,
) -> Result<SanAttribution, MuObserveError> {
    if sans.is_empty() {
        return Err(MuObserveError::SanViolation(
            "No SAN entries available for client attribution".into(),
        ));
    }

    if let Some(suffix) = allowed_dns_suffix {
        let clean_suffix = suffix.trim_start_matches('.');
        let matches_suffix = sans.iter().any(|s| {
            s == clean_suffix
                || s.ends_with(&format!(".{clean_suffix}"))
                || s.starts_with(&format!("spiffe://{clean_suffix}/"))
        });
        if !matches_suffix {
            return Err(MuObserveError::SanViolation(format!(
                "Client certificate SANs {sans:?} do not match required domain '{clean_suffix}'"
            )));
        }
    }

    let mut resolved_node: Option<String> = None;
    let mut resolved_service: Option<String> = None;

    for san in sans {
        if let Some(rest) = san.strip_prefix("spiffe://") {
            let parts: Vec<&str> = rest.split('/').collect();
            // e.g. spiffe://cluster.internal/node/worker-riscv64/service/mu-ci-worker
            if parts.len() >= 5 && parts[1] == "node" && parts[3] == "service" {
                resolved_node = Some(parts[2].to_string());
                resolved_service = Some(parts[4].to_string());
                break;
            } else if parts.len() >= 3 {
                resolved_node = Some(parts[1].to_string());
                resolved_service = Some(parts[2].to_string());
                break;
            }
        }
    }

    if resolved_node.is_none() {
        for san in sans {
            if san.contains("://") {
                continue;
            }
            if let Some(suffix) = allowed_dns_suffix {
                let clean_suffix = format!(".{}", suffix.trim_start_matches('.'));
                let stripped = san.strip_suffix(&clean_suffix).unwrap_or(san.as_str());
                let labels: Vec<&str> = stripped.split('.').filter(|s| !s.is_empty()).collect();
                if labels.len() >= 2 {
                    resolved_service = Some(labels[0].to_string());
                    resolved_node = Some(labels[1].to_string());
                    break;
                } else if labels.len() == 1 && resolved_node.is_none() {
                    resolved_node = Some(labels[0].to_string());
                }
            } else {
                let labels: Vec<&str> = san.split('.').filter(|s| !s.is_empty()).collect();
                if (labels.len() == 2 || labels.len() >= 4)
                    && is_known_platform_service_name(labels[0])
                {
                    resolved_service = Some(labels[0].to_string());
                    resolved_node = Some(labels[1].to_string());
                    break;
                } else if !labels.is_empty() && resolved_node.is_none() {
                    resolved_node = Some(labels[0].to_string());
                }
            }
        }
    }

    let node_id = resolved_node.ok_or_else(|| {
        MuObserveError::SanViolation(format!(
            "Could not extract node_id from client SANs {sans:?}"
        ))
    })?;

    Ok(SanAttribution {
        raw_sans: sans.to_vec(),
        node_id,
        service_name: resolved_service,
    })
}

/// Builds a `rustls::ServerConfig` enforcing mutual TLS (`WebPkiClientVerifier`) rooted in
/// the provided `step-ca` CA bundle PEM.
pub fn build_mtls_server_config(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<ServerConfig, MuObserveError> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let mut ca_cursor = Cursor::new(ca_cert_pem.as_bytes());
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut ca_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| MuObserveError::Tls(format!("Failed to parse CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(MuObserveError::Tls(
            "CA PEM contains no certificates".into(),
        ));
    }

    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| MuObserveError::Tls(format!("Failed to add CA cert: {e}")))?;
    }

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
        .build()
        .map_err(|e| MuObserveError::Tls(format!("Failed to build client verifier: {e}")))?;

    let mut srv_cursor = Cursor::new(server_cert_pem.as_bytes());
    let srv_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut srv_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| MuObserveError::Tls(format!("Failed to parse server cert PEM: {e}")))?;

    let mut key_cursor = Cursor::new(server_key_pem.as_bytes());
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_reader(&mut key_cursor)
        .map_err(|e| MuObserveError::Tls(format!("Failed to parse server key PEM: {e}")))?;

    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(srv_certs, key)
        .map_err(|e| MuObserveError::Tls(format!("Failed to build ServerConfig: {e}")))?;

    Ok(server_config)
}

/// Builds and validates a `MuIsolation` [`KernelSandbox`] execution plan confining the
/// `MuObserve` daemon's filesystem access to `data_dir` and bounded `RLIMIT_MEMLOCK`.
pub fn build_sandbox_execution_plan(
    data_dir: &Path,
    arch: &str,
) -> Result<SandboxExecutionPlan, MuObserveError> {
    let sandbox = KernelSandbox::new();
    let policy = EffectiveSandboxPolicy {
        node_id: "node-a".to_string(),
        arch: arch.to_string(),
        backend: SandboxBackendKind::Kernel,
        read_paths: vec![
            Path::new("/usr").to_path_buf(),
            Path::new("/etc").to_path_buf(),
        ],
        write_paths: vec![data_dir.to_path_buf()],
        exec_paths: vec![Path::new("/usr/local/bin").to_path_buf()],
        network_mode: NetworkEgressMode::RestrictedCidrs(vec!["192.0.2.0/24".to_string()]),
        memlock_limit_kb: 65_536,
        max_pids: 128,
        max_memory_mb: 4096,
        max_cpu_cores: 4,
        cpu_affinity_mask: None,
        require_set_ai_thread: false,
        bind_tcp_ports: Vec::new(),
        connect_tcp_ports: Vec::new(),
        selinux_exec_context: None,
        strict_write_paths: false,
    };
    sandbox.validate_host_support(&policy)?;
    let argv = vec![OsString::from("/usr/local/bin/mu-observable-hub")];
    let plan = sandbox.build_execution_plan(&policy, &argv)?;
    Ok(plan)
}

/// Startup self-confinement configuration for `mu-observable-hub` in `--serve` mode.
#[derive(Debug, Clone)]
pub struct HubSandboxConfig {
    pub db_path: std::path::PathBuf,
    pub parquet_root: std::path::PathBuf,
    pub tls_dirs: Vec<std::path::PathBuf>,
    pub memlock_limit_kb: u64,
    pub enforce_landlock_on_linux: bool,
}

impl Default for HubSandboxConfig {
    fn default() -> Self {
        Self {
            db_path: std::path::PathBuf::from(crate::config::CANONICAL_DB_PATHS[0]),
            parquet_root: std::path::PathBuf::from(crate::config::CANONICAL_PARQUET_ROOT),
            tls_dirs: vec![
                std::path::PathBuf::from("/etc/mu-observable-hub/tls"),
                std::path::PathBuf::from("/etc/muobserve/tls"),
            ],
            memlock_limit_kb: 65_536,
            enforce_landlock_on_linux: true,
        }
    }
}

fn normalize_absolute_path(path: &Path) -> std::path::PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        std::path::PathBuf::from("/").join(path)
    }
}

fn push_unique_path(list: &mut Vec<std::path::PathBuf>, path: std::path::PathBuf) {
    if !list.iter().any(|existing| existing == &path) {
        list.push(path);
    }
}

fn is_path_traversable(path: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
    )
}

/// Builds the [`DaemonSandboxSpec`] for `mu-observable-hub` covering DuckDB storage, cold
/// Parquet root, TLS certificate directories, resolver/CA files, and system libraries.
#[must_use]
pub fn build_hub_sandbox_spec(cfg: &HubSandboxConfig) -> DaemonSandboxSpec {
    let mut read_paths = Vec::new();
    for candidate in [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/ssl",
        "/etc/mu-observable-hub",
        "/etc/muobserve",
        "/usr",
        "/lib",
        "/lib64",
        "/dev",
        "/proc",
    ] {
        let p = Path::new(candidate);
        if is_path_traversable(p) {
            push_unique_path(&mut read_paths, p.to_path_buf());
        }
    }
    for dir in &cfg.tls_dirs {
        let abs_dir = normalize_absolute_path(dir);
        if is_path_traversable(&abs_dir) {
            push_unique_path(&mut read_paths, abs_dir);
        }
    }

    let abs_db = normalize_absolute_path(&cfg.db_path);
    let db_parent = abs_db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/var/lib/mu-observable-hub"))
        .to_path_buf();
    let abs_parquet = normalize_absolute_path(&cfg.parquet_root);

    let mut write_paths = Vec::new();
    push_unique_path(&mut write_paths, db_parent);
    push_unique_path(&mut write_paths, abs_parquet);
    push_unique_path(&mut write_paths, std::path::PathBuf::from("/tmp"));

    DaemonSandboxSpec {
        service_name: "mu-observable-hub".to_string(),
        memlock_limit_kb: cfg.memlock_limit_kb,
        enforce_landlock: cfg.enforce_landlock_on_linux,
        set_no_new_privs: true,
        require_selinux: false,
        require_apparmor: false,
        read_paths,
        write_paths,
        exec_paths: vec![
            std::path::PathBuf::from("/usr/local/bin"),
            std::path::PathBuf::from("/usr/bin"),
        ],
        bind_tcp_ports: Vec::new(),
        connect_tcp_ports: Vec::new(),
        scope_abstract_unix: false,
        scope_signal: false,
    }
}

/// Applies startup `RLIMIT_MEMLOCK`, host MAC posture inspection, `PR_SET_NO_NEW_PRIVS`, and
/// Landlock self-confinement for `mu-observable-hub`.
pub fn apply_hub_startup_sandbox(
    cfg: &HubSandboxConfig,
) -> Result<DaemonSandboxReport, MuObserveError> {
    let spec = build_hub_sandbox_spec(cfg);
    if cfg.enforce_landlock_on_linux {
        let report = apply_daemon_self_sandbox(&spec)?;
        Ok(report)
    } else {
        let _ = LandlockRuleBuilder::build_rules_from_paths(
            &spec.read_paths,
            &spec.write_paths,
            &spec.exec_paths,
        )?;
        Ok(DaemonSandboxReport {
            service_name: spec.service_name,
            memlock_bytes: spec.memlock_limit_kb.saturating_mul(1024),
            no_new_privs: false,
            landlock: None,
            mac_posture: detect_host_mac_posture(),
        })
    }
}

fn is_node_edge_collector(attr: &SanAttribution) -> bool {
    attr.service_name.as_deref().is_some_and(|svc| {
        svc.eq_ignore_ascii_case("muobserve-collector")
            || svc.eq_ignore_ascii_case("mu-observable-collector")
            || svc.eq_ignore_ascii_case("muobservable-collector")
    })
}

fn has_non_empty_json_job_id(attributes_json: &str) -> bool {
    let trimmed = attributes_json.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return false;
    };
    map.get("job_id")
        .or_else(|| map.get("ci.job_id"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty())
}

fn apply_san_policy_with_job_origin(
    attribution: &SanAttribution,
    policy: SanEnforcementPolicy,
    node_id: &mut String,
    service_name: &mut String,
    has_job_id: bool,
) -> Result<(), MuObserveError> {
    let preserve_job_origin = policy == SanEnforcementPolicy::OverrideWithCertSan
        && has_job_id
        && !node_id.trim().is_empty();
    if !preserve_job_origin {
        enforce_san_on_item(attribution, policy, node_id, Some(service_name))?;
    } else if service_name.trim().is_empty() {
        if let Some(expected_svc) = attribution.service_name.as_ref() {
            *service_name = expected_svc.clone();
        }
    }
    Ok(())
}

/// Validates or overrides `node_id` and `service_name` on a batch item using [`SanAttribution`].
fn enforce_san_on_item(
    attr: &SanAttribution,
    policy: SanEnforcementPolicy,
    node_id: &mut String,
    service_name: Option<&mut String>,
) -> Result<(), MuObserveError> {
    match policy {
        SanEnforcementPolicy::RejectMismatch => {
            if *node_id != attr.node_id {
                return Err(MuObserveError::SanViolation(format!(
                    "Batch node_id '{}' spoofs or mismatches authenticated client certificate SAN node_id '{}'",
                    node_id, attr.node_id
                )));
            }
            if let (Some(batch_svc), Some(expected_svc)) =
                (service_name, attr.service_name.as_ref())
            {
                if *batch_svc != *expected_svc {
                    return Err(MuObserveError::SanViolation(format!(
                        "Batch service_name '{}' mismatches authenticated client certificate SAN service_name '{}'",
                        batch_svc, expected_svc
                    )));
                }
            }
            Ok(())
        }
        SanEnforcementPolicy::OverrideWithCertSan => {
            *node_id = attr.node_id.clone();
            if let (Some(batch_svc), Some(expected_svc)) =
                (service_name, attr.service_name.as_ref())
            {
                if !is_node_edge_collector(attr) || batch_svc.trim().is_empty() {
                    *batch_svc = expected_svc.clone();
                }
            }
            Ok(())
        }
    }
}

/// Dispatches a single `MUOB`-framed payload (`MSG_TYPE_ARROW_*` or `MSG_TYPE_FORY_CONTROL`)
/// against `HotDuckDbStore`, enforcing client certificate [`SanAttribution`] and returning the
/// response frame (`(IpcHeader, Vec<u8>)`).
pub fn dispatch_frame(
    store: &HotDuckDbStore,
    config: &IngestServerConfig,
    attribution: &SanAttribution,
    header: &IpcHeader,
    payload: &[u8],
) -> Result<(IpcHeader, Vec<u8>), MuObserveError> {
    match header.msg_type {
        MSG_TYPE_ARROW_OTEL_LOGS => {
            let mut entries = decode_log_batch(payload)?;
            let redactor = DeterministicSecretRedactor::new();
            for e in &mut entries {
                let has_job_id = e.job_id.as_deref().is_some_and(|j| !j.trim().is_empty());
                apply_san_policy_with_job_origin(
                    attribution,
                    config.san_policy,
                    &mut e.node_id,
                    &mut e.service_name,
                    has_job_id,
                )?;
                if config.redact_on_ingest {
                    e.redact_in_place(&redactor);
                }
            }
            let accepted_rows = store.insert_logs(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_OTEL_SPANS => {
            let mut entries = decode_span_batch(payload)?;
            let redactor = DeterministicSecretRedactor::new();
            for e in &mut entries {
                let has_job_id = has_non_empty_json_job_id(&e.attributes_json);
                apply_san_policy_with_job_origin(
                    attribution,
                    config.san_policy,
                    &mut e.node_id,
                    &mut e.service_name,
                    has_job_id,
                )?;
                if config.redact_on_ingest {
                    e.redact_in_place(&redactor);
                }
            }
            let accepted_rows = store.insert_spans_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_OTEL_METRICS => {
            let mut entries = decode_metric_batch(payload)?;
            for e in &mut entries {
                enforce_san_on_item(
                    attribution,
                    config.san_policy,
                    &mut e.node_id,
                    Some(&mut e.service_name),
                )?;
            }
            let accepted_rows = store.insert_metrics_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_TEST_RUNS => {
            let mut entries = decode_test_run_batch(payload)?;
            for e in &mut entries {
                enforce_san_on_item(attribution, config.san_policy, &mut e.node_id, None)?;
            }
            let accepted_rows = store.insert_test_runs_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_BENCH_RUNS => {
            let mut entries = decode_benchmark_run_batch(payload)?;
            for e in &mut entries {
                enforce_san_on_item(attribution, config.san_policy, &mut e.node_id, None)?;
            }
            let accepted_rows = store.insert_benchmark_runs_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_UX_QOE => {
            let mut entries = decode_ux_qoe_batch(payload)?;
            let redactor = DeterministicSecretRedactor::new();
            for e in &mut entries {
                enforce_san_on_item(
                    attribution,
                    config.san_policy,
                    &mut e.node_id,
                    Some(&mut e.service_name),
                )?;
                if config.redact_on_ingest {
                    e.redact_in_place(&redactor);
                }
            }
            let accepted_rows = store.insert_ux_qoe_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_LOGBERT_ANOMALIES => {
            let mut entries = decode_logbert_anomaly_batch(payload)?;
            let redactor = DeterministicSecretRedactor::new();
            for e in &mut entries {
                enforce_san_on_item(attribution, config.san_policy, &mut e.node_id, None)?;
                if config.redact_on_ingest {
                    e.redact_in_place(&redactor);
                }
            }
            let accepted_rows = store.insert_logbert_anomalies_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_CAD_DFM => {
            let mut entries = decode_cad_dfm_batch(payload)?;
            let redactor = DeterministicSecretRedactor::new();
            for e in &mut entries {
                enforce_san_on_item(
                    attribution,
                    config.san_policy,
                    &mut e.node_id,
                    Some(&mut e.service_name),
                )?;
                if config.redact_on_ingest {
                    e.redact_in_place(&redactor);
                }
            }
            let accepted_rows = store.insert_cad_dfm_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_ARROW_MEDIA_PROVENANCE => {
            let mut entries = decode_media_provenance_batch(payload)?;
            let redactor = DeterministicSecretRedactor::new();
            for e in &mut entries {
                enforce_san_on_item(
                    attribution,
                    config.san_policy,
                    &mut e.node_id,
                    Some(&mut e.service_name),
                )?;
                if config.redact_on_ingest {
                    e.redact_in_place(&redactor);
                }
            }
            let accepted_rows = store.insert_media_provenance_batch(&entries)?;
            encode_wal_ack_frame(header.sequence, accepted_rows, true, None)
        }
        MSG_TYPE_FORY_CONTROL => {
            let req_env = decode_control_envelope_shared(payload)?;
            let resp_env = dispatch_control_rpc(store, req_env)?;
            let resp_bytes = encode_control_envelope_shared(&resp_env)?;
            let resp_hdr = IpcHeader::new(
                MSG_TYPE_FORY_CONTROL,
                resp_bytes.len() as u32,
                0,
                header.sequence,
            );
            Ok((resp_hdr, resp_bytes))
        }
        other => Err(MuObserveError::Validation(format!(
            "Unsupported MUOB frame message type: {other:#06x}"
        ))),
    }
}

fn shared_fory_registry() -> Result<&'static fory::Fory, IpcError> {
    static SHARED_FORY: OnceLock<fory::Fory> = OnceLock::new();
    if let Some(fory) = SHARED_FORY.get() {
        return Ok(fory);
    }
    let built = create_fory_registry()?;
    let _ = SHARED_FORY.set(built);
    SHARED_FORY.get().ok_or_else(|| {
        IpcError::Fory(fory::Error::invalid_data(
            "Failed to initialize shared Fory registry",
        ))
    })
}

fn encode_control_envelope_shared(envelope: &ControlRpcEnvelope) -> Result<Vec<u8>, IpcError> {
    let fory = shared_fory_registry()?;
    let mut buf = Vec::new();
    fory.serialize_to(&mut buf, envelope)?;
    Ok(buf)
}

fn decode_control_envelope_shared(bytes: &[u8]) -> Result<ControlRpcEnvelope, IpcError> {
    let fory = shared_fory_registry()?;
    Ok(fory.deserialize::<ControlRpcEnvelope>(bytes)?)
}

fn encode_wal_ack_frame(
    sequence: u64,
    accepted_rows: u32,
    ok: bool,
    error_message: Option<String>,
) -> Result<(IpcHeader, Vec<u8>), MuObserveError> {
    let ack = WalBatchAck {
        sequence,
        accepted_rows,
        ok,
        error_message,
    };
    let env = ControlRpcEnvelope::WalAck(ack);
    let bytes = encode_control_envelope_shared(&env)?;
    let hdr = IpcHeader::new(MSG_TYPE_WAL_ACK, bytes.len() as u32, 0, sequence);
    Ok((hdr, bytes))
}

fn dispatch_control_rpc(
    store: &HotDuckDbStore,
    envelope: ControlRpcEnvelope,
) -> Result<ControlRpcEnvelope, MuObserveError> {
    match envelope {
        ControlRpcEnvelope::Noop => Ok(ControlRpcEnvelope::Noop),
        ControlRpcEnvelope::UpsertJobRecordReq(req) => {
            let branch_slice = req.branch_snapshot.as_slice();
            let count = store.upsert_ci_state_batch(
                std::slice::from_ref(&req.record),
                branch_slice,
                &req.submodule_snapshots,
            )?;
            Ok(ControlRpcEnvelope::UpsertJobRecordResp(
                UpsertJobRecordResponse {
                    request_id: req.request_id,
                    accepted: true,
                    upserted_count: count,
                    error_message: None,
                },
            ))
        }
        ControlRpcEnvelope::UpsertJobBatchReq(req) => {
            let count = store.upsert_ci_state_batch(
                &req.records,
                &req.branch_snapshots,
                &req.submodule_snapshots,
            )?;
            Ok(ControlRpcEnvelope::UpsertJobRecordResp(
                UpsertJobRecordResponse {
                    request_id: req.request_id,
                    accepted: true,
                    upserted_count: count,
                    error_message: None,
                },
            ))
        }
        ControlRpcEnvelope::QueryJobsHistoryReq(req) => {
            let records = store.query_jobs_history(&req)?;
            Ok(ControlRpcEnvelope::QueryJobsHistoryResp(
                QueryJobsHistoryResponse {
                    request_id: req.request_id,
                    records,
                },
            ))
        }
        ControlRpcEnvelope::QueryBranchSnapshotsReq(req) => {
            let snapshots = store.query_branch_snapshots(&req)?;
            Ok(ControlRpcEnvelope::QueryBranchSnapshotsResp(
                QueryBranchSnapshotsResponse {
                    request_id: req.request_id,
                    snapshots,
                },
            ))
        }
        ControlRpcEnvelope::QuerySubmoduleSnapshotsReq(req) => {
            let snapshots = store.query_submodule_snapshots(&req)?;
            Ok(ControlRpcEnvelope::QuerySubmoduleSnapshotsResp(
                QuerySubmoduleSnapshotsResponse {
                    request_id: req.request_id,
                    snapshots,
                },
            ))
        }
        ControlRpcEnvelope::RegressionGateReq(req) => {
            let report = evaluate_regression_gate(store, &req)?;
            Ok(ControlRpcEnvelope::RegressionGateResp(report))
        }
        ControlRpcEnvelope::CanarySloReq(req) => {
            let now_ns = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
            let resp = evaluate_canary_slo(store, &req, Some(now_ns))?;
            Ok(ControlRpcEnvelope::CanarySloResp(resp))
        }
        ControlRpcEnvelope::QoeSloReq(req) => {
            let now_ns = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
            let resp = evaluate_qoe_slo(store, &req, Some(now_ns))?;
            Ok(ControlRpcEnvelope::QoeSloResp(resp))
        }
        other => Err(MuObserveError::Validation(format!(
            "Unexpected ControlRpcEnvelope variant on server ingress: {other:?}"
        ))),
    }
}

/// Zero-trust `step-ca` mTLS ingestion server handling `MUOB`-framed Arrow telemetry batches
/// and Apache Fory control-plane RPC requests.
pub struct MtlsIngestServer {
    store: HotDuckDbStore,
    config: IngestServerConfig,
    tls_config: Arc<ServerConfig>,
}

/// Returns `true` when an IPC frame write error represents a benign peer disconnect.
#[must_use]
pub(crate) fn is_benign_peer_disconnect(err: &IpcError) -> bool {
    matches!(
        err,
        IpcError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            )
    )
}

impl MtlsIngestServer {
    /// Creates a new [`MtlsIngestServer`].
    #[must_use]
    pub fn new(
        store: HotDuckDbStore,
        config: IngestServerConfig,
        tls_config: Arc<ServerConfig>,
    ) -> Self {
        Self {
            store,
            config,
            tls_config,
        }
    }

    /// Processes a single framed request on an already-authenticated stream with verified [`SanAttribution`].
    pub async fn handle_single_frame_on_stream<S>(
        store: &HotDuckDbStore,
        config: &IngestServerConfig,
        attribution: &SanAttribution,
        stream: &mut S,
    ) -> Result<(), MuObserveError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (hdr, payload) = read_frame(stream).await?;
        let (resp_hdr, resp_payload) = dispatch_frame(store, config, attribution, &hdr, &payload)?;
        write_frame(stream, &resp_hdr, &resp_payload).await?;
        Ok(())
    }

    /// Binds a TCP listener and serves mTLS connections until the listener task is aborted.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), MuObserveError> {
        let flush_store = self.store.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15));
            loop {
                ticker.tick().await;
                let store_clone = flush_store.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = store_clone.flush_delayed(false);
                })
                .await;
            }
        });

        let acceptor = TlsAcceptor::from(Arc::clone(&self.tls_config));
        loop {
            let (tcp_stream, peer_addr): (tokio::net::TcpStream, SocketAddr) =
                listener.accept().await?;
            let acceptor = acceptor.clone();
            let store = self.store.clone();
            let config = self.config.clone();

            tokio::spawn(async move {
                let mut tls_stream = match acceptor.accept(tcp_stream).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(peer = %peer_addr, error = %e, "mTLS handshake failed");
                        return;
                    }
                };
                let (_, server_conn) = tls_stream.get_ref();
                let Some(certs) = server_conn.peer_certificates() else {
                    tracing::warn!(peer = %peer_addr, "mTLS peer did not present client certificates");
                    let _ = tls_stream.shutdown().await;
                    return;
                };
                let Some(leaf_cert) = certs.first() else {
                    tracing::warn!(peer = %peer_addr, "mTLS peer presented empty client certificate chain");
                    let _ = tls_stream.shutdown().await;
                    return;
                };
                let attribution = match resolve_san_identity(
                    leaf_cert.as_ref(),
                    config.allowed_dns_suffix.as_deref(),
                ) {
                    Ok(attr) => attr,
                    Err(e) => {
                        tracing::warn!(peer = %peer_addr, error = %e, "mTLS SAN identity resolution failed");
                        let _ = tls_stream.shutdown().await;
                        return;
                    }
                };

                while let Ok((hdr, payload)) = read_frame(&mut tls_stream).await {
                    let store_clone = store.clone();
                    let config_clone = config.clone();
                    let attr_clone = attribution.clone();
                    let seq = hdr.sequence;
                    let dispatch_res = tokio::task::spawn_blocking(move || {
                        dispatch_frame(&store_clone, &config_clone, &attr_clone, &hdr, &payload)
                    })
                    .await
                    .map_err(|e| MuObserveError::Io(std::io::Error::other(e.to_string())))
                    .and_then(|r| r);
                    match dispatch_res {
                        Ok((resp_hdr, resp_payload)) => {
                            if let Err(e) =
                                write_frame(&mut tls_stream, &resp_hdr, &resp_payload).await
                            {
                                if is_benign_peer_disconnect(&e) {
                                    tracing::debug!(peer = %peer_addr, error = %e, "mTLS peer disconnected while writing frame response");
                                } else {
                                    tracing::warn!(peer = %peer_addr, error = %e, "Failed to write mTLS frame response");
                                }
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(peer = %peer_addr, error = %e, "mTLS frame dispatch error");
                            if let Ok((err_hdr, err_payload)) =
                                encode_wal_ack_frame(seq, 0, false, Some(e.to_string()))
                            {
                                let _ = write_frame(&mut tls_stream, &err_hdr, &err_payload).await;
                            }
                            break;
                        }
                    }
                }

                let _ = tls_stream.shutdown().await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mu_observable_ipc::{
        encode_log_batch, CentralJobRecord, OtelLogEntry, QueryJobsHistoryRequest,
        UpsertJobRecordRequest,
    };
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
    use tempfile::tempdir;

    fn generate_client_cert_with_sans(dns_san: &str, uri_san: Option<&str>) -> Vec<u8> {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![dns_san.to_string()]).unwrap();
        if let Some(uri) = uri_san {
            params
                .subject_alt_names
                .push(SanType::URI(uri.try_into().unwrap()));
        }
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns_san);
        params.distinguished_name = dn;
        let cert = params.self_signed(&key_pair).unwrap();
        cert.der().to_vec()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_san_extraction_and_spoofing_rejection() {
        let store = HotDuckDbStore::open_in_memory().expect("open in memory");
        let cert_der = generate_client_cert_with_sans(
            "action-runner-worker.worker-riscv64.cluster.internal",
            Some("spiffe://cluster.internal/node/worker-riscv64/service/action-runner-worker"),
        );

        let attr = resolve_san_identity(&cert_der, Some("cluster.internal"))
            .expect("resolve san identity");
        assert_eq!(attr.node_id, "worker-riscv64");
        assert_eq!(attr.service_name.as_deref(), Some("action-runner-worker"));

        // Attempt to ingest a batch spoofing node_id = "node-a" when client cert SAN is "worker-riscv64"
        let spoofed_logs = vec![OtelLogEntry {
            timestamp_unix_nano: 1_700_000_000_000_000_000,
            trace_id: "trace-1".into(),
            span_id: "span-1".into(),
            severity_number: 9,
            severity_text: "INFO".into(),
            service_name: "action-runner-worker".into(),
            node_id: "node-a".into(), // Spoofed!
            body: "spoofed log".into(),
            attributes_json: "{}".into(),
            job_id: None,
            stage_id: None,
        }];
        let payload = encode_log_batch(&spoofed_logs).expect("encode logs");
        let hdr = IpcHeader::new(MSG_TYPE_ARROW_LOGS, payload.len() as u32, 0, 77);

        let config = IngestServerConfig {
            san_policy: SanEnforcementPolicy::RejectMismatch,
            redact_on_ingest: true,
            allowed_dns_suffix: Some("cluster.internal".into()),
        };

        let res = dispatch_frame(&store, &config, &attr, &hdr, &payload);
        assert!(
            matches!(res, Err(MuObserveError::SanViolation(_))),
            "Spoofed node_id must be rejected with SanViolation"
        );
        assert_eq!(store.count_rows("otel_logs").unwrap(), 0);

        // Now verify authentic batch with matching node_id = "worker-riscv64" succeeds
        let valid_logs = vec![OtelLogEntry {
            node_id: "worker-riscv64".into(),
            ..spoofed_logs[0].clone()
        }];
        let valid_payload = encode_log_batch(&valid_logs).expect("encode valid logs");
        let valid_hdr = IpcHeader::new(MSG_TYPE_ARROW_LOGS, valid_payload.len() as u32, 0, 78);

        let (ack_hdr, ack_bytes) =
            dispatch_frame(&store, &config, &attr, &valid_hdr, &valid_payload)
                .expect("dispatch valid batch");
        assert_eq!(ack_hdr.msg_type, MSG_TYPE_WAL_ACK);
        let decoded_env = decode_control_envelope_shared(&ack_bytes).expect("decode ack");
        assert_eq!(
            decoded_env,
            ControlRpcEnvelope::WalAck(CollectorBatchAck {
                sequence: 78,
                accepted_rows: 1,
                ok: true,
                error_message: None,
            })
        );
        assert_eq!(store.count_rows("otel_logs").unwrap(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_fory_ci_state_crud_and_muisolation_sandbox_plan() {
        let store = HotDuckDbStore::open_in_memory().expect("open in memory");
        let attr = SanAttribution {
            raw_sans: vec!["node-a.cluster.internal".into()],
            node_id: "node-a".into(),
            service_name: Some("action-runner-controller".into()),
        };
        let config = IngestServerConfig::default();

        let job = CentralJobRecord {
            job_id: "job-777".into(),
            event_type: "push".into(),
            repo_name: "LMA1980/MuObserve".into(),
            repo_key: "lma1980/muobserve".into(),
            clone_url: "https://github.com/LMA1980/MuObserve.git".into(),
            commit_sha: "abcdef".into(),
            ref_name: "refs/heads/main".into(),
            branch_key: "main".into(),
            sender: "LMA1980".into(),
            queued_at_us: 100,
            updated_at_us: 200,
            status_state: "Completed".into(),
            exit_code: Some(0),
            duration_secs: Some(12),
            quality_score: Some(99),
            letter_grade: Some("A+".into()),
            coverage_pct: Some(94.0),
            benchmark_summary: None,
            tests_passed: Some(25),
            tests_total: Some(25),
            advisories_count: Some(0),
            clippy_warnings: Some(0),
            record_json: "{}".into(),
        };

        let req_env = ControlRpcEnvelope::UpsertJobRecordReq(UpsertJobRecordRequest {
            request_id: "req-upsert-1".into(),
            record: job.clone(),
            branch_snapshot: None,
            submodule_snapshots: Vec::new(),
        });
        let req_bytes = encode_control_envelope_shared(&req_env).unwrap();
        let req_hdr = IpcHeader::new(MSG_TYPE_FORY_CONTROL, req_bytes.len() as u32, 0, 1);

        let (_, resp_bytes) = dispatch_frame(&store, &config, &attr, &req_hdr, &req_bytes).unwrap();
        let resp_env = decode_control_envelope_shared(&resp_bytes).unwrap();
        assert!(matches!(
            resp_env,
            ControlRpcEnvelope::UpsertJobRecordResp(UpsertJobRecordResponse {
                accepted: true,
                upserted_count: 1,
                ..
            })
        ));

        let q_env = ControlRpcEnvelope::QueryJobsHistoryReq(QueryJobsHistoryRequest {
            request_id: "req-q-1".into(),
            repo_key: Some("lma1980/muobserve".into()),
            branch_key: None,
            job_id: None,
            limit: 10,
        });
        let q_bytes = encode_control_envelope_shared(&q_env).unwrap();
        let q_hdr = IpcHeader::new(MSG_TYPE_FORY_CONTROL, q_bytes.len() as u32, 0, 2);
        let (_, q_resp_bytes) = dispatch_frame(&store, &config, &attr, &q_hdr, &q_bytes).unwrap();
        let q_resp = decode_control_envelope_shared(&q_resp_bytes).unwrap();
        match q_resp {
            ControlRpcEnvelope::QueryJobsHistoryResp(r) => {
                assert_eq!(r.records, vec![job]);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // Verify shared Fory registry singleton pointer identity across repeated calls
        let reg1 = shared_fory_registry().expect("shared fory 1");
        let reg2 = shared_fory_registry().expect("shared fory 2");
        assert!(
            std::ptr::eq(reg1, reg2),
            "shared_fory_registry must return a single static Fory instance to avoid TLS ContextCache leaks"
        );

        // Verify MuIsolation KernelSandbox execution plan
        let dir = tempdir().unwrap();
        let plan = build_sandbox_execution_plan(dir.path(), "riscv64gc")
            .expect("build KernelSandbox plan");
        assert_eq!(plan.backend, SandboxBackendKind::Kernel);
        assert!(!plan.landlock_rules.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_collector_san_preserves_forwarded_service_name_across_logs_spans_and_metrics() {
        use mu_observable_ipc::{
            encode_log_batch, encode_metric_batch, encode_span_batch, OtelLogEntry,
            OtelMetricEntry, OtelSpanEntry,
        };

        for collector_svc in ["muobserve-collector", "mu-observable-collector"] {
            let store = HotDuckDbStore::open_in_memory().expect("open store");
            let collector_attr = SanAttribution {
                raw_sans: vec![format!("{collector_svc}.node-a.cluster.internal")],
                node_id: "node-a".into(),
                service_name: Some(collector_svc.into()),
            };
            let override_cfg = IngestServerConfig {
                san_policy: SanEnforcementPolicy::OverrideWithCertSan,
                redact_on_ingest: true,
                allowed_dns_suffix: Some("cluster.internal".into()),
            };

            let logs = vec![
                OtelLogEntry {
                    timestamp_unix_nano: 1_700_000_100_000_000_000,
                    trace_id: "tr-sent-1".into(),
                    span_id: "sp-sent-1".into(),
                    severity_number: 13,
                    severity_text: "WARN".into(),
                    service_name: "musentinel".into(),
                    node_id: "spoofed-local-host".into(),
                    body: "psi_dstate alert".into(),
                    attributes_json: "{}".into(),
                    job_id: None,
                    stage_id: None,
                },
                OtelLogEntry {
                    timestamp_unix_nano: 1_700_000_100_000_000_001,
                    trace_id: "tr-sent-1".into(),
                    span_id: "sp-sent-2".into(),
                    severity_number: 9,
                    severity_text: "INFO".into(),
                    service_name: "   ".into(),
                    node_id: "spoofed-local-host".into(),
                    body: "collector heartbeat".into(),
                    attributes_json: "{}".into(),
                    job_id: None,
                    stage_id: None,
                },
            ];
            let log_payload = encode_log_batch(&logs).expect("encode logs");
            let log_hdr = IpcHeader::new(MSG_TYPE_ARROW_LOGS, log_payload.len() as u32, 0, 1);
            dispatch_frame(
                &store,
                &override_cfg,
                &collector_attr,
                &log_hdr,
                &log_payload,
            )
            .expect("dispatch collector logs");

            let spans = vec![OtelSpanEntry {
                trace_id: "tr-sent-1".into(),
                span_id: "sp-sent-1".into(),
                parent_span_id: None,
                service_name: "musentinel".into(),
                node_id: "spoofed-local-host".into(),
                span_name: "sentinel.psi.sample".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: 1_700_000_100_000_000_000,
                end_time_unix_nano: 1_700_000_100_001_000_000,
                duration_ns: 1_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            }];
            let span_payload = encode_span_batch(&spans).expect("encode spans");
            let span_hdr = IpcHeader::new(MSG_TYPE_ARROW_SPANS, span_payload.len() as u32, 0, 2);
            dispatch_frame(
                &store,
                &override_cfg,
                &collector_attr,
                &span_hdr,
                &span_payload,
            )
            .expect("dispatch collector spans");

            let metrics = vec![OtelMetricEntry {
                timestamp_unix_nano: 1_700_000_100_000_000_000,
                service_name: "musentinel".into(),
                node_id: "spoofed-local-host".into(),
                metric_name: "cpu.utilization".into(),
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
            }];
            let metric_payload = encode_metric_batch(&metrics).expect("encode metrics");
            let metric_hdr =
                IpcHeader::new(MSG_TYPE_ARROW_METRICS, metric_payload.len() as u32, 0, 3);
            dispatch_frame(
                &store,
                &override_cfg,
                &collector_attr,
                &metric_hdr,
                &metric_payload,
            )
            .expect("dispatch collector metrics");

            let conn = store.lock_conn().expect("lock conn");
            let (log_svc, log_node): (String, String) = conn
                .query_row(
                    "SELECT service_name, node_id FROM v_logs WHERE span_id = 'sp-sent-1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("query musentinel log");
            assert_eq!(log_svc, "musentinel");
            assert_eq!(log_node, "node-a");

            let fallback_svc: String = conn
                .query_row(
                    "SELECT service_name FROM v_logs WHERE span_id = 'sp-sent-2'",
                    [],
                    |r| r.get(0),
                )
                .expect("query empty service_name fallback log");
            assert_eq!(fallback_svc, collector_svc);

            let (span_svc, span_node): (String, String) = conn
                .query_row(
                    "SELECT service_name, node_id FROM v_traces WHERE span_id = 'sp-sent-1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("query musentinel span");
            assert_eq!(span_svc, "musentinel");
            assert_eq!(span_node, "node-a");

            let (metric_svc, metric_node): (String, String) = conn
                .query_row("SELECT service_name, node_id FROM v_metrics", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .expect("query musentinel metric");
            assert_eq!(metric_svc, "musentinel");
            assert_eq!(metric_node, "node-a");
            drop(conn);

            // Direct non-collector service SAN still overrides service_name under OverrideWithCertSan
            let direct_attr = SanAttribution {
                raw_sans: vec!["k3-manager.node-a.cluster.internal".into()],
                node_id: "node-a".into(),
                service_name: Some("k3-manager".into()),
            };
            let direct_span = encode_span_batch(&[OtelSpanEntry {
                span_id: "sp-direct-1".into(),
                service_name: "spoofed-service".into(),
                ..spans[0].clone()
            }])
            .unwrap();
            let direct_hdr = IpcHeader::new(MSG_TYPE_ARROW_SPANS, direct_span.len() as u32, 0, 4);
            dispatch_frame(
                &store,
                &override_cfg,
                &direct_attr,
                &direct_hdr,
                &direct_span,
            )
            .expect("dispatch direct span");
            let conn = store.lock_conn().expect("lock conn");
            let direct_svc: String = conn
                .query_row(
                    "SELECT service_name FROM v_traces WHERE span_id = 'sp-direct-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(direct_svc, "k3-manager");
            drop(conn);

            // RejectMismatch remains fail-closed for mismatched service_name
            let reject_cfg = IngestServerConfig {
                san_policy: SanEnforcementPolicy::RejectMismatch,
                redact_on_ingest: true,
                allowed_dns_suffix: Some("cluster.internal".into()),
            };
            let mismatched_span = encode_span_batch(&[OtelSpanEntry {
                node_id: "node-a".into(),
                service_name: "musentinel".into(),
                ..spans[0].clone()
            }])
            .unwrap();
            let reject_hdr =
                IpcHeader::new(MSG_TYPE_ARROW_SPANS, mismatched_span.len() as u32, 0, 5);
            let res = dispatch_frame(
                &store,
                &reject_cfg,
                &direct_attr,
                &reject_hdr,
                &mismatched_span,
            );
            assert!(matches!(res, Err(MuObserveError::SanViolation(_))));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ci_job_span_preserve_job_origin_parity() {
        use mu_observable_ipc::{encode_span_batch, OtelSpanEntry};

        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let attr = SanAttribution {
            raw_sans: vec!["action-runner-controller.node-a.cluster.internal".into()],
            node_id: "node-a".into(),
            service_name: Some("action-runner-controller".into()),
        };
        let override_cfg = IngestServerConfig {
            san_policy: SanEnforcementPolicy::OverrideWithCertSan,
            redact_on_ingest: true,
            allowed_dns_suffix: Some("cluster.internal".into()),
        };

        let ci_spans = vec![
            OtelSpanEntry {
                trace_id: "tr-ci-1".into(),
                span_id: "sp-ci-ctrl".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "controller".into(),
                span_name: "ci.pipeline.run:repo".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: 1_700_000_200_000_000_000,
                end_time_unix_nano: 1_700_000_205_000_000_000,
                duration_ns: 5_000_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: r#"{"job_id":"job-1","repo":"LMA1980/mu-observable-hub"}"#.into(),
            },
            OtelSpanEntry {
                trace_id: "tr-ci-1".into(),
                span_id: "sp-ci-worker".into(),
                parent_span_id: Some("sp-ci-ctrl".into()),
                service_name: "mu-ci-worker".into(),
                node_id: "worker-riscv64".into(),
                span_name: "ci.stage.dispatch:test-check".into(),
                span_kind: "CLIENT".into(),
                start_time_unix_nano: 1_700_000_201_000_000_000,
                end_time_unix_nano: 1_700_000_204_000_000_000,
                duration_ns: 3_000_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: r#"{"job_id":"job-1","stage_id":"test-check"}"#.into(),
            },
            // Non-job span (empty job_id) must still be overridden to cert SAN
            OtelSpanEntry {
                trace_id: "tr-ci-1".into(),
                span_id: "sp-non-job".into(),
                parent_span_id: None,
                service_name: "spoofed-svc".into(),
                node_id: "spoofed-node".into(),
                span_name: "non.job.op".into(),
                span_kind: "INTERNAL".into(),
                start_time_unix_nano: 1_700_000_200_000_000_000,
                end_time_unix_nano: 1_700_000_200_100_000_000,
                duration_ns: 100_000_000,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: r#"{"job_id":"   "}"#.into(),
            },
        ];

        let payload = encode_span_batch(&ci_spans).expect("encode spans");
        let hdr = IpcHeader::new(MSG_TYPE_ARROW_SPANS, payload.len() as u32, 0, 10);
        dispatch_frame(&store, &override_cfg, &attr, &hdr, &payload)
            .expect("dispatch ci job spans");

        let conn = store.lock_conn().expect("lock conn");
        let (ctrl_svc, ctrl_node): (String, String) = conn
            .query_row(
                "SELECT service_name, node_id FROM v_traces WHERE span_id = 'sp-ci-ctrl'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(ctrl_svc, "mu-ci-controller");
        assert_eq!(ctrl_node, "controller");

        let (wrk_svc, wrk_node): (String, String) = conn
            .query_row(
                "SELECT service_name, node_id FROM v_traces WHERE span_id = 'sp-ci-worker'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(wrk_svc, "mu-ci-worker");
        assert_eq!(wrk_node, "worker-riscv64");

        let (non_job_svc, non_job_node): (String, String) = conn
            .query_row(
                "SELECT service_name, node_id FROM v_traces WHERE span_id = 'sp-non-job'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(non_job_svc, "action-runner-controller");
        assert_eq!(non_job_node, "node-a");
        drop(conn);

        // RejectMismatch remains fail-closed even when job_id is present in attributes_json
        let reject_cfg = IngestServerConfig {
            san_policy: SanEnforcementPolicy::RejectMismatch,
            redact_on_ingest: true,
            allowed_dns_suffix: Some("cluster.internal".into()),
        };
        let reject_payload = encode_span_batch(&ci_spans[..1]).unwrap();
        let reject_hdr = IpcHeader::new(MSG_TYPE_ARROW_SPANS, reject_payload.len() as u32, 0, 11);
        let res = dispatch_frame(&store, &reject_cfg, &attr, &reject_hdr, &reject_payload);
        assert!(matches!(res, Err(MuObserveError::SanViolation(_))));
    }

    #[test]
    fn test_canonical_and_legacy_service_san_recognition() {
        let canonical_services = [
            "mu-observable-sentinel",
            "mu-observable-collector",
            "mu-observable-hub",
            "mu-registry",
            "mu-ci-controller",
            "mu-ci-worker",
            "mu-cd-controller",
            "mu-cd-agent",
            "jero-manager",
            "jero-engine",
            "jero-kv-cache",
            "jero-runner",
        ];
        let legacy_services = [
            "musentinel",
            "muregist",
            "actionrunner-controller",
            "actionrunner-worker",
            "action-runner-controller",
            "action-runner-worker",
            "muconde-controller",
            "muconde-agent",
            "muobserve",
            "muobserve-collector",
            "k3-manager",
            "k3-engine",
            "model-runner",
        ];

        for svc in canonical_services.iter().chain(legacy_services.iter()) {
            assert!(
                is_known_platform_service_name(svc),
                "expected '{svc}' to be recognized as platform service"
            );

            // DNS SAN with explicit allowed_dns_suffix
            let dns_attr = resolve_san_identity_from_list(
                &[format!("{svc}.worker-aarch64.cluster.internal")],
                Some("cluster.internal"),
            )
            .expect("resolve dns with suffix");
            assert_eq!(dns_attr.node_id, "worker-aarch64");
            assert_eq!(dns_attr.service_name.as_deref(), Some(*svc));

            // DNS SAN without allowed_dns_suffix (still attributes canonical/legacy service + node)
            let dns_no_suffix = resolve_san_identity_from_list(
                &[format!("{svc}.worker-aarch64.cluster.internal")],
                None,
            )
            .expect("resolve dns without suffix");
            assert_eq!(dns_no_suffix.node_id, "worker-aarch64");
            assert_eq!(dns_no_suffix.service_name.as_deref(), Some(*svc));

            // SPIFFE URI SAN
            let uri_attr = resolve_san_identity_from_list(
                &[format!(
                    "spiffe://cluster.internal/node/worker-riscv64/service/{svc}"
                )],
                Some("cluster.internal"),
            )
            .expect("resolve spiffe uri");
            assert_eq!(uri_attr.node_id, "worker-riscv64");
            assert_eq!(uri_attr.service_name.as_deref(), Some(*svc));
        }

        // Multi-SAN cert where node SAN precedes service SAN still extracts service_name
        let multi_attr = resolve_san_identity_from_list(
            &[
                "node-a.cluster.internal".to_string(),
                "mu-cd-controller.node-a.cluster.internal".to_string(),
            ],
            Some("cluster.internal"),
        )
        .expect("resolve multi-san");
        assert_eq!(multi_attr.node_id, "node-a");
        assert_eq!(multi_attr.service_name.as_deref(), Some("mu-cd-controller"));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_canonical_collector_forwards_canonical_platform_services() {
        use mu_observable_ipc::{encode_log_batch, OtelLogEntry};

        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let collector_attr = SanAttribution {
            raw_sans: vec!["mu-observable-collector.worker-aarch64.cluster.internal".into()],
            node_id: "worker-aarch64".into(),
            service_name: Some("mu-observable-collector".into()),
        };
        let cfg = IngestServerConfig {
            san_policy: SanEnforcementPolicy::OverrideWithCertSan,
            redact_on_ingest: true,
            allowed_dns_suffix: Some("cluster.internal".into()),
        };

        let forwarded_services = [
            "mu-observable-sentinel",
            "mu-registry",
            "mu-ci-controller",
            "mu-ci-worker",
            "mu-cd-controller",
            "mu-cd-agent",
            "jero-manager",
            "jero-engine",
            "jero-kv-cache",
            "jero-runner",
        ];

        let logs: Vec<OtelLogEntry> = forwarded_services
            .iter()
            .enumerate()
            .map(|(i, svc)| OtelLogEntry {
                timestamp_unix_nano: 1_700_000_500_000_000_000 + i64::try_from(i).unwrap_or(0),
                trace_id: format!("tr-canon-{i}"),
                span_id: format!("sp-canon-{i}"),
                severity_number: 9,
                severity_text: "INFO".into(),
                service_name: (*svc).into(),
                node_id: "untrusted-local".into(),
                body: format!("canonical telemetry from {svc}"),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            })
            .collect();

        let payload = encode_log_batch(&logs).expect("encode logs");
        let hdr = IpcHeader::new(MSG_TYPE_ARROW_LOGS, payload.len() as u32, 0, 99);
        dispatch_frame(&store, &cfg, &collector_attr, &hdr, &payload)
            .expect("dispatch canonical collector logs");

        let conn = store.lock_conn().expect("lock conn");
        for (i, svc) in forwarded_services.iter().enumerate() {
            let (got_svc, got_node): (String, String) = conn
                .query_row(
                    "SELECT service_name, node_id FROM v_logs WHERE span_id = ?1",
                    duckdb::params![format!("sp-canon-{i}")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("query canonical log");
            assert_eq!(got_svc, *svc);
            assert_eq!(got_node, "worker-aarch64");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[cfg_attr(miri, ignore)]
    async fn test_single_worker_reentrant_auth_introspection_and_mtls_rpc_no_deadlock() {
        use std::io::{Read, Write};
        use std::net::TcpListener as StdTcpListener;

        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use mu_observable_ipc::{decode_control_envelope, encode_control_envelope};
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::pki_types::ServerName;
        use rustls::server::WebPkiClientVerifier;
        use rustls::{ClientConfig, RootCertStore, ServerConfig, StreamOwned};
        use tower::ServiceExt;

        use crate::ingress::IngressEngine;
        use crate::server::auth::{
            IntrospectionClientConfig, MuAuthFolioVerifier, ObsAuthVerifier,
        };
        use crate::server::console_api::build_console_api_router_with_auth;

        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }

        // Synthetic CA + server cert (localhost / 127.0.0.1) + client cert (node-a.cluster.internal).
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
            CertificateParams::new(vec!["node-a.cluster.internal".to_string()]).unwrap();
        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let ca_pem = ca_cert.pem();
        let srv_pem = srv_cert.pem();
        let srv_key_pem = srv_key.serialize_pem();
        let cli_pem = cli_cert.pem();
        let cli_key_pem = cli_key.serialize_pem();

        // Start MtlsIngestServer on the SAME single-worker Tokio runtime as the HTTP router.
        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let ingest_tls = Arc::new(
            build_mtls_server_config(&ca_pem, &srv_pem, &srv_key_pem)
                .expect("build ingest mTLS config"),
        );
        let ingest_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ingest");
        let ingest_port = ingest_listener.local_addr().expect("ingest addr").port();
        let ingest_server = MtlsIngestServer::new(
            store.clone(),
            IngestServerConfig {
                san_policy: SanEnforcementPolicy::OverrideWithCertSan,
                redact_on_ingest: true,
                allowed_dns_suffix: Some("cluster.internal".into()),
            },
            ingest_tls,
        );
        let ingest_handle = tokio::spawn(async move {
            let _ = ingest_server.serve(ingest_listener).await;
        });

        // Build mock mTLS introspection server whose session handler makes a re-entrant mTLS
        // `QueryJobsHistoryReq` RPC to `MtlsIngestServer` before returning HTTP 200 JSON.
        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap();
        let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store.clone()))
            .build()
            .unwrap();
        let mock_srv_cfg = Arc::new(
            ServerConfig::builder()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(
                    vec![CertificateDer::from(srv_cert.der().to_vec())],
                    PrivateKeyDer::from_pem_slice(srv_key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
        );
        let rpc_client_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_client_auth_cert(
                    vec![CertificateDer::from(cli_cert.der().to_vec())],
                    PrivateKeyDer::from_pem_slice(cli_key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
        );

        let auth_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind auth mock");
        let auth_port = auth_listener.local_addr().expect("auth addr").port();
        let rpc_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rpc_done_srv = Arc::clone(&rpc_done);
        let stop_srv = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv_flag = Arc::clone(&stop_srv);
        auth_listener
            .set_nonblocking(true)
            .expect("nonblocking auth listener");
        std::thread::spawn(move || {
            while !stop_srv_flag.load(std::sync::atomic::Ordering::Acquire) {
                let Ok((stream, _)) = auth_listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                };
                let mock_srv_cfg = Arc::clone(&mock_srv_cfg);
                let rpc_client_cfg = Arc::clone(&rpc_client_cfg);
                let rpc_done_srv = Arc::clone(&rpc_done_srv);
                let stop_conn = Arc::clone(&stop_srv_flag);
                std::thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let Ok(conn) = rustls::ServerConnection::new(mock_srv_cfg) else {
                        return;
                    };
                    let mut tls = StreamOwned::new(conn, stream);
                    let mut req_buf = [0u8; 2048];
                    let Ok(n) = tls.read(&mut req_buf) else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    if req_str.contains("/internal/auth/v1/events") {
                        let _ = tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                        );
                        let _ = tls.flush();
                        while !stop_conn.load(std::sync::atomic::Ordering::Acquire) {
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                        return;
                    }
                    if !req_str.contains("/internal/auth/v1/sessions/alice") {
                        return;
                    }

                    // Re-entrant mTLS Fory RPC back to MtlsIngestServer on `127.0.0.1:{ingest_port}`.
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let rpc_ok = rt.block_on(async move {
                        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", ingest_port))
                            .await
                            .ok()?;
                        let connector = tokio_rustls::TlsConnector::from(rpc_client_cfg);
                        let mut rpc_tls = connector
                            .connect(ServerName::try_from("localhost".to_string()).ok()?, tcp)
                            .await
                            .ok()?;
                        let req_env =
                            ControlRpcEnvelope::QueryJobsHistoryReq(QueryJobsHistoryRequest {
                                request_id: "req-reentrant-1".into(),
                                repo_key: None,
                                branch_key: None,
                                job_id: None,
                                limit: 5,
                            });
                        let payload = encode_control_envelope(&req_env).ok()?;
                        let hdr = IpcHeader::new(MSG_TYPE_FORY_CONTROL, payload.len() as u32, 0, 1);
                        write_frame(&mut rpc_tls, &hdr, &payload).await.ok()?;
                        let (_rhdr, rbytes) = read_frame(&mut rpc_tls).await.ok()?;
                        let renv = decode_control_envelope(&rbytes).ok()?;
                        matches!(renv, ControlRpcEnvelope::QueryJobsHistoryResp(_)).then_some(())
                    });
                    if rpc_ok.is_none() {
                        let _ = tls.write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = tls.flush();
                        return;
                    }
                    rpc_done_srv.store(true, std::sync::atomic::Ordering::Release);

                    let body = serde_json::json!({
                        "principal": "alice",
                        "active_roles": ["operator"],
                        "active_policies": ["system:status.read", "obs:logs.read"],
                        "issued_at_ms": 1_700_000_000_000_u64,
                        "expires_at_ms": null,
                        "revoked": false
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                });
            }
        });

        let verifier: Arc<dyn ObsAuthVerifier> =
            Arc::new(MuAuthFolioVerifier::with_mtls_introspection(
                Some("edge-secret-reentrant"),
                &["folio:system:status"],
                IntrospectionClientConfig {
                    introspection_url: format!("https://127.0.0.1:{auth_port}"),
                    events_url: None,
                    ca_cert_pem: Some(ca_pem),
                    client_cert_pem: Some(cli_pem),
                    client_key_pem: Some(cli_key_pem),
                    cache_ttl_ms: 15_000,
                },
            ));
        let ingress = IngressEngine::new(store.clone(), "node-a".into());
        let router = build_console_api_router_with_auth(store, ingress, verifier);

        let resp = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/obs/v1/logs?limit=10")
                    .header("X-Proxy-Secret", "edge-secret-reentrant")
                    .header("X-Forwarded-User", "alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router response");
        let status = resp.status();
        if status != StatusCode::OK {
            let body = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .unwrap()
                .to_bytes();
            stop_srv.store(true, std::sync::atomic::Ordering::Release);
            panic!(
                "expected 200 OK, got {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }
        assert!(
            rpc_done.load(std::sync::atomic::Ordering::Acquire),
            "re-entrant QueryJobsHistoryReq RPC did not run"
        );
        stop_srv.store(true, std::sync::atomic::Ordering::Release);
        ingest_handle.abort();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_hub_sandbox_spec_paths_and_default_enforcement() {
        let defaults = HubSandboxConfig::default();
        assert!(
            defaults.enforce_landlock_on_linux,
            "HubSandboxConfig::default() must enable Landlock enforcement by default on Linux"
        );
        assert_eq!(defaults.memlock_limit_kb, 65_536);

        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("data/hot.duckdb");
        let parquet_root = dir.path().join("parquet");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&parquet_root).unwrap();
        std::fs::create_dir_all(&tls_dir).unwrap();

        let cfg = HubSandboxConfig {
            db_path: db_path.clone(),
            parquet_root: parquet_root.clone(),
            tls_dirs: vec![tls_dir.clone()],
            memlock_limit_kb: 65_536,
            enforce_landlock_on_linux: false,
        };
        let spec = build_hub_sandbox_spec(&cfg);
        assert_eq!(spec.service_name, "mu-observable-hub");
        assert!(spec.set_no_new_privs);
        assert_eq!(spec.memlock_limit_kb, 65_536);

        for expected_ro in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/ssl",
            "/usr",
            "/lib",
            "/lib64",
            "/dev",
            "/proc",
        ] {
            assert!(
                spec.read_paths
                    .contains(&std::path::PathBuf::from(expected_ro)),
                "missing read_path {expected_ro}"
            );
        }
        assert!(spec.read_paths.contains(&tls_dir));
        assert!(spec
            .write_paths
            .contains(&db_path.parent().unwrap().to_path_buf()));
        assert!(spec.write_paths.contains(&parquet_root));
        assert!(spec.write_paths.contains(&std::path::PathBuf::from("/tmp")));

        let report = apply_hub_startup_sandbox(&cfg).expect("apply hub sandbox dry-run");
        assert_eq!(report.service_name, "mu-observable-hub");
        assert_eq!(report.memlock_bytes, 65_536 * 1024);
        assert!(report.landlock.is_none());
    }

    #[test]
    fn test_is_benign_peer_disconnect_classification() {
        use std::io::ErrorKind;

        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::UnexpectedEof,
        ] {
            let err = IpcError::Io(std::io::Error::new(kind, "peer gone"));
            assert!(
                is_benign_peer_disconnect(&err),
                "{kind:?} must be classified as benign peer disconnect"
            );
        }

        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
            ErrorKind::Other,
        ] {
            let err = IpcError::Io(std::io::Error::new(kind, "non-benign"));
            assert!(
                !is_benign_peer_disconnect(&err),
                "{kind:?} must remain a warning-level error"
            );
        }

        assert!(!is_benign_peer_disconnect(&IpcError::InvalidMagic));
        assert!(!is_benign_peer_disconnect(&IpcError::MalformedHeader(
            "bad header".into()
        )));
    }
}
