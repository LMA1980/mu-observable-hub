use serde_json::{Map, Value};

/// Controls whether [`PrivacyRedactor`] applies full privacy masking or credential-only scrubbing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedactionMode {
    /// Applies full 3-stage privacy redaction: hostname aliasing, IPv4 anonymization,
    /// secret/token scrubbing, and host path scrubbing (`<path-redacted>`).
    #[default]
    FullRedaction,
    /// Applies unconditional secret/token scrubbing (`Bearer ...`, PATs, API keys, key-value
    /// secrets) while preserving raw non-secret filesystem paths, URIs, hostnames, and IPv4
    /// literals for sessions holding `obs:unredacted.read` / `system:unredacted.read`.
    SecretsOnly,
}

/// Deterministic 3-stage privacy redaction and partial-masking engine (`M6.1`, issues `#22`–`#28`)
/// applied across all public read-only observability APIs (`/api/v1/*`, `/api/v1/console/*`,
/// and `/api/observe/*`).
#[derive(Debug, Clone, Default)]
pub struct PrivacyRedactor {
    mode: RedactionMode,
}

impl PrivacyRedactor {
    /// Creates a new [`PrivacyRedactor`] in [`RedactionMode::FullRedaction`] mode.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: RedactionMode::FullRedaction,
        }
    }

    /// Creates a [`PrivacyRedactor`] with an explicit [`RedactionMode`].
    #[must_use]
    pub const fn with_mode(mode: RedactionMode) -> Self {
        Self { mode }
    }

    /// Creates a [`PrivacyRedactor`] scoped to the caller's `obs:unredacted.read` grant:
    /// `true` selects [`RedactionMode::SecretsOnly`]; `false` selects [`RedactionMode::FullRedaction`].
    #[must_use]
    pub const fn for_unredacted_read(unredacted_read: bool) -> Self {
        if unredacted_read {
            Self::with_mode(RedactionMode::SecretsOnly)
        } else {
            Self::new()
        }
    }

    /// Returns the configured [`RedactionMode`].
    #[must_use]
    pub const fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// Unconditionally scrubs credential tokens, Bearer headers, PATs, and key-value secrets.
    #[must_use]
    pub fn scrub_secrets_only(&self, input: &str) -> String {
        scrub_secrets_and_tokens(input)
    }

    /// Applies conditional privacy masking (internal hostname aliasing, RFC 5737 IPv4 masking,
    /// and host path scrubbing) without secret scrubbing.
    #[must_use]
    pub fn mask_privacy(&self, input: &str) -> String {
        let stage1 = alias_internal_hostnames(input);
        let stage2 = anonymize_ipv4_rfc5737(&stage1);
        scrub_host_paths(&stage2)
    }

    /// Executes the configured redaction pipeline on an arbitrary string:
    /// - In [`RedactionMode::FullRedaction`]:
    ///   1. **Stage 1 (Hostname & Domain Aliasing)**: Maps internal lab hostnames
    ///      (`node-a.example.invalid`, `node-b.example.invalid`, `worker-riscv64.example.invalid`).
    ///   2. **Stage 2 (IPv4 RFC 5737 Anonymization)**: Maps private RFC 1918, loopback, and
    ///      link-local IPv4 addresses (`10.x.y.z`, `172.16-31.x.y`, `127.x.y.z`)
    ///      deterministically into `192.0.2.x` (`TEST-NET-1`).
    ///   3. **Stage 3 (Secret, Token & Host Path Scrubbing)**: Scrubs `Bearer ...`, `ghp_...`,
    ///      `github_pat_...`, `glpat-...`, API keys, and host paths (`/var/lib/...`, `/etc/...`,
    ///      `/Users/...`, `/home/...`) to `[REDACTED]` / `<path-redacted>`.
    /// - In [`RedactionMode::SecretsOnly`]: runs unconditional secret/credential scrubbing only,
    ///   preserving raw non-secret paths, URIs, hostnames, and IPv4 addresses.
    #[must_use]
    pub fn redact_str(&self, input: &str) -> String {
        match self.mode {
            RedactionMode::FullRedaction => {
                let stage3_secrets = self.scrub_secrets_only(input);
                self.mask_privacy(&stage3_secrets)
            }
            RedactionMode::SecretsOnly => self.scrub_secrets_only(input),
        }
    }

    /// Normalizes and aliases a host or node identifier (`node-a.example.invalid` -> `node-a`,
    /// `worker-riscv64.example.invalid` -> `worker-riscv64`, `node-b.example.invalid` -> `node-b`)
    /// in [`RedactionMode::FullRedaction`], or scrubs secrets only in [`RedactionMode::SecretsOnly`].
    #[must_use]
    pub fn redact_host(&self, host: &str) -> String {
        match self.mode {
            RedactionMode::FullRedaction => {
                let aliased = alias_internal_hostnames(host);
                let short = fqdn_to_shortname(&aliased);
                let stage2 = anonymize_ipv4_rfc5737(&short);
                scrub_host_paths(&scrub_secrets_and_tokens(&stage2))
            }
            RedactionMode::SecretsOnly => self.scrub_secrets_only(host),
        }
    }

    /// Parses an OpenTelemetry `attributes_json` string and recursively scrubs all keys and
    /// values while preserving JSON structure.
    #[must_use]
    pub fn redact_attributes_json(&self, attributes_json: &str) -> Value {
        let trimmed = attributes_json.trim();
        if trimmed.is_empty() {
            return Value::Object(Map::new());
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(mut val) => {
                self.redact_json_value(&mut val);
                val
            }
            Err(_) => {
                let mut map = Map::new();
                map.insert("raw".to_string(), Value::String(self.redact_str(trimmed)));
                Value::Object(map)
            }
        }
    }

    /// Recursively scrubs a [`serde_json::Value`] in place.
    pub fn redact_json_value(&self, val: &mut Value) {
        match val {
            Value::String(s) => {
                *s = self.redact_str(s);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_value(item);
                }
            }
            Value::Object(map) => {
                let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
                for (k, mut v) in entries {
                    let clean_key = self.redact_str(&k);
                    if is_sensitive_attribute_key(&clean_key) {
                        map.insert(clean_key, Value::String("[REDACTED]".to_string()));
                    } else if matches!(
                        clean_key.as_str(),
                        "host.name" | "node_id" | "node.id" | "net.host.name" | "server.address"
                    ) {
                        if let Value::String(s) = &v {
                            map.insert(clean_key, Value::String(self.redact_host(s)));
                        } else {
                            self.redact_json_value(&mut v);
                            map.insert(clean_key, v);
                        }
                    } else {
                        self.redact_json_value(&mut v);
                        map.insert(clean_key, v);
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// Applies partial console masking (`#23`–`#28`):
/// - Internal hostname aliasing (`node-a`, `node-b`, `worker-riscv64`)
/// - FQDN shortname extraction (`worker.example.invalid` -> `worker`)
/// - IPv4 3rd-octet masking (`192.0.2.117` -> `192.0.###.117`)
/// - Filesystem path trimming to the last 2 segments (`/a/b/c/d.rs` -> `.../c/d.rs`)
/// - Secret and credential token redaction (`[REDACTED]`)
#[must_use]
pub fn sanitize_console_value(input: &str) -> String {
    let aliased = alias_internal_hostnames_keep_shortname_domains(input);
    let fqdn_clean = strip_embedded_internal_domains(&aliased);
    let ipv4_masked = mask_ipv4_third_octet(&fqdn_clean);
    let secret_clean = scrub_secrets_and_tokens(&ipv4_masked);
    trim_path_last_two_segments(&secret_clean)
}

/// Stage 1: Maps internal lab hostnames to generic aliases (`node-a`, `node-b`,
/// `worker-riscv64`) and replaces internal domain suffixes with `.example.invalid`.
#[must_use]
pub fn alias_internal_hostnames(input: &str) -> String {
    let with_hosts = replace_internal_host_tokens(input);
    let s1 = replace_case_insensitive(&with_hosts, ".corp.internal", ".example.invalid");
    let s2 = replace_case_insensitive(&s1, ".local", ".example.invalid");
    replace_case_insensitive(&s2, ".internal", ".example.invalid")
}

fn alias_internal_hostnames_keep_shortname_domains(input: &str) -> String {
    replace_internal_host_tokens(input)
}

fn configured_hostname_alias_pairs() -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mappings_opt = crate::config::non_empty_env_first(&[
        "MU_OBSERVABLE_HUB_HOSTNAME_ALIASES",
        "MU_OBSERVABLE_HOSTNAME_ALIASES",
        "MUOBSERVE_HOSTNAME_ALIASES",
        "MU_CD_CONTROLLER_NODE_MAP",
        "MUCONDE_NODE_MAP",
    ]);
    if let Some(mappings) = mappings_opt {
        for pair in mappings.split(',') {
            if let Some((k, v)) = pair.split_once(':').or_else(|| pair.split_once('=')) {
                let k_trim = k.trim();
                let v_trim = v.trim();
                if !k_trim.is_empty() && !v_trim.is_empty() {
                    pairs.push((k_trim.to_string(), v_trim.to_string()));
                }
            }
        }
    }
    pairs
}

/// Returns raw configured internal hostname keys `[k1, ...]` whose public alias `v` (`k != v`)
/// matches `token` (after lowercasing and stripping an optional `.example.invalid` suffix).
pub(crate) fn reverse_hostname_aliases_for_token(token: &str) -> Vec<String> {
    let lower = token.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Vec::new();
    }
    let bare = lower.strip_suffix(".example.invalid").unwrap_or(&lower);
    let mut out = Vec::new();
    for (k, v) in configured_hostname_alias_pairs() {
        let k_lower = k.to_ascii_lowercase();
        let v_lower = v.to_ascii_lowercase();
        if k_lower == v_lower {
            continue;
        }
        let v_bare = v_lower.strip_suffix(".example.invalid").unwrap_or(&v_lower);
        if bare == v_bare || lower == v_lower {
            if !out.contains(&k_lower) {
                out.push(k_lower.clone());
            }
            if let Some((k_short, _)) = k_lower.split_once('.') {
                if !k_short.is_empty()
                    && k_short != v_bare
                    && k_short != v_lower
                    && !out.contains(&k_short.to_string())
                {
                    out.push(k_short.to_string());
                }
            }
        }
    }
    out
}

/// Returns `true` if `token` probes a configured raw internal hostname `k` (`k != v`), an
/// internal domain suffix (`.corp.internal`, `.internal`, `.local`), or a Stage-3 secret prefix
/// (`ghp_`, `github_pat_`, `glpat-`, `sk-`, `ak_`, `gho_`, `ghs_`, `ghr_`, `akia`).
pub(crate) fn is_sensitive_or_oracle_query_token(token: &str) -> bool {
    const SECRET_PREFIXES: &[&str] = &[
        "ghp_",
        "github_pat_",
        "glpat-",
        "sk-",
        "ak_",
        "gho_",
        "ghs_",
        "ghr_",
        "akia",
    ];
    const INTERNAL_SUFFIXES: &[&str] = &[".corp.internal", ".internal", ".local"];

    let lower = token.trim().to_ascii_lowercase();
    let body = lower.strip_prefix("svc:").unwrap_or(&lower);
    if body.is_empty() {
        return false;
    }

    let mut raw_hosts: Vec<String> = Vec::new();
    for (k, v) in configured_hostname_alias_pairs() {
        let k_lower = k.to_ascii_lowercase();
        let v_lower = v.to_ascii_lowercase();
        if k_lower == v_lower {
            continue;
        }
        let v_bare = v_lower.strip_suffix(".example.invalid").unwrap_or(&v_lower);
        if !raw_hosts.contains(&k_lower) {
            raw_hosts.push(k_lower.clone());
        }
        if let Some((k_short, _)) = k_lower.split_once('.') {
            if !k_short.is_empty()
                && k_short != v_bare
                && k_short != v_lower
                && !raw_hosts.contains(&k_short.to_string())
            {
                raw_hosts.push(k_short.to_string());
            }
        }
    }

    std::iter::once(body)
        .chain(body.split(['=', '<', '>', '/', ':']))
        .any(|seg| {
            let clean =
                seg.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ','));
            if clean.is_empty() {
                return false;
            }
            if SECRET_PREFIXES.iter().any(|p| clean.starts_with(p)) {
                return true;
            }
            let no_dot = clean.trim_end_matches('.');
            if INTERNAL_SUFFIXES.iter().any(|suf| no_dot.ends_with(suf)) {
                return true;
            }
            let bare = no_dot.strip_suffix(".example.invalid").unwrap_or(no_dot);
            raw_hosts.iter().any(|raw| no_dot == raw || bare == raw)
        })
}

fn replace_internal_host_tokens(input: &str) -> String {
    let mut s = input.to_string();
    for (k_trim, v_trim) in configured_hostname_alias_pairs() {
        s = replace_token_boundary_ci(&s, &k_trim, &v_trim);
    }
    s
}

fn replace_token_boundary_ci(input: &str, needle: &str, replacement: &str) -> String {
    if input.is_empty() || needle.is_empty() {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let n_bytes = needle.as_bytes();
    if bytes.len() < n_bytes.len() {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + n_bytes.len() <= bytes.len()
            && input[i..i + n_bytes.len()].eq_ignore_ascii_case(needle)
        {
            let prev_ok = i == 0 || !is_host_ident_char(bytes[i - 1]);
            let next_ok =
                i + n_bytes.len() == bytes.len() || !is_host_ident_char(bytes[i + n_bytes.len()]);
            if prev_ok && next_ok {
                out.push_str(replacement);
                i += n_bytes.len();
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const fn is_host_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn replace_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    if input.is_empty() || needle.is_empty() || input.len() < needle.len() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if i + needle.len() <= input.len()
            && input[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            out.push_str(replacement);
            i += needle.len();
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Normalizes an FQDN to its shortname (`worker.example.invalid` -> `worker`,
/// `api.ci.example.invalid` -> `api`, `node-a.example.invalid` -> `node-a`).
/// If the input is an IPv4 address or does not contain a domain suffix, returns the aliased input.
#[must_use]
pub fn fqdn_to_shortname(input: &str) -> String {
    let aliased = replace_internal_host_tokens(input.trim());
    if parse_exact_ipv4(&aliased).is_some() {
        return aliased;
    }
    if !aliased.contains(' ') && !aliased.contains('/') && aliased.contains('.') {
        if let Some(first_label) = aliased.split('.').next() {
            if !first_label.is_empty()
                && first_label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return first_label.to_string();
            }
        }
    }
    strip_embedded_internal_domains(&aliased)
}

fn strip_embedded_internal_domains(input: &str) -> String {
    let mut current = input.to_string();
    for suffix in &[
        ".cluster.internal",
        ".corp.internal",
        ".example.invalid",
        ".internal",
        ".local",
        ".lan",
    ] {
        current = replace_case_insensitive(&current, suffix, "");
    }
    current
}

/// Stage 2 (RFC 5737 Anonymizer): Maps private RFC 1918, loopback, and link-local IPv4 addresses
/// deterministically into `192.0.2.x` (`TEST-NET-1`).
#[must_use]
pub fn anonymize_ipv4_rfc5737(input: &str) -> String {
    transform_ipv4_literals(input, |a, b, c, d| {
        if is_private_or_local_ipv4(a, b, c, d) {
            let host_octet = deterministic_testnet_octet(a, b, c, d);
            format!("192.0.2.{host_octet}")
        } else {
            format!("{a}.{b}.{c}.{d}")
        }
    })
}

/// Masks the 3rd octet of any IPv4 address literal `A.B.C.D` into `A.B.###.D`
/// (e.g. `192.0.2.117` -> `192.0.###.117`).
#[must_use]
pub fn mask_ipv4_third_octet(input: &str) -> String {
    transform_ipv4_literals(input, |a, b, _c, d| format!("{a}.{b}.###.{d}"))
}

const fn is_private_or_local_ipv4(a: u8, b: u8, _c: u8, _d: u8) -> bool {
    a == 10
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
        || a == 127
        || (a == 169 && b == 254)
}

const fn deterministic_testnet_octet(a: u8, b: u8, c: u8, d: u8) -> u8 {
    // Deterministic FNV-1a-inspired mixing across all 4 octets mapped to 1..=254
    let mut hash: u32 = 2_166_136_261;
    hash = (hash ^ (a as u32)).wrapping_mul(16_777_619);
    hash = (hash ^ (b as u32)).wrapping_mul(16_777_619);
    hash = (hash ^ (c as u32)).wrapping_mul(16_777_619);
    hash = (hash ^ (d as u32)).wrapping_mul(16_777_619);
    ((hash % 254) as u8) + 1
}

fn parse_exact_ipv4(s: &str) -> Option<(u8, u8, u8, u8)> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let a = parts[0].parse::<u8>().ok()?;
    let b = parts[1].parse::<u8>().ok()?;
    let c = parts[2].parse::<u8>().ok()?;
    let d = parts[3].parse::<u8>().ok()?;
    Some((a, b, c, d))
}

fn transform_ipv4_literals<F>(input: &str, mut f: F) -> String
where
    F: FnMut(u8, u8, u8, u8) -> String,
{
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !is_ipv4_neighbor_char(bytes[i - 1])) {
            if let Some((a, b, c, d, consumed)) = try_parse_ipv4_at(&input[i..]) {
                let end_idx = i + consumed;
                if end_idx == bytes.len() || !is_ipv4_neighbor_char(bytes[end_idx]) {
                    out.push_str(&f(a, b, c, d));
                    i = end_idx;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const fn is_ipv4_neighbor_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.'
}

fn try_parse_ipv4_at(s: &str) -> Option<(u8, u8, u8, u8, usize)> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut octets = [0u8; 4];

    for (idx, slot) in octets.iter_mut().enumerate() {
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && (pos - start) < 3 {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        if pos < bytes.len() && bytes[pos].is_ascii_digit() {
            return None;
        }
        let num_str = &s[start..pos];
        if num_str.len() > 1 && num_str.starts_with('0') {
            return None;
        }
        *slot = num_str.parse::<u8>().ok()?;
        if idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }

    Some((octets[0], octets[1], octets[2], octets[3], pos))
}

/// Stage 3a: Scrubs bearer tokens, GitHub/GitLab PATs, API keys, and key-value secrets to `[REDACTED]`.
#[must_use]
pub fn scrub_secrets_and_tokens(input: &str) -> String {
    let s1 = redact_prefixed_tokens(input);
    let s2 = redact_bearer_scheme(&s1);
    redact_key_value_secrets(&s2)
}

fn redact_prefixed_tokens(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "github_pat_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghr_",
        "glpat-",
        "sk-",
        "AKIA",
    ];

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        let mut matched_prefix = None;
        for &prefix in PREFIXES {
            if i + prefix.len() <= bytes.len() && &input[i..i + prefix.len()] == prefix {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                if prev_ok {
                    matched_prefix = Some(prefix);
                    break;
                }
            }
        }

        if let Some(prefix) = matched_prefix {
            let mut end = i + prefix.len();
            while end < bytes.len() && is_token_body_char(bytes[end]) {
                end += 1;
            }
            if end > i + prefix.len() {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

const fn is_token_body_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn redact_bearer_scheme(input: &str) -> String {
    let needle = "bearer ";
    if input.len() < needle.len() {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + needle.len() <= bytes.len()
            && input[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                out.push_str("Bearer [REDACTED]");
                i += needle.len();
                while i < bytes.len() && bytes[i] == b' ' {
                    i += 1;
                }
                while i < bytes.len() && is_secret_value_char(bytes[i]) {
                    i += 1;
                }
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_value_secrets(input: &str) -> String {
    const KEYS: &[&str] = &[
        "authorization",
        "x-api-key",
        "api_key",
        "apikey",
        "webhook_secret",
        "client_secret",
        "password",
        "passwd",
        "secret",
        "token",
        "cookie",
        "set-cookie",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched_key: Option<&str> = None;
        for &key in KEYS {
            if i + key.len() < bytes.len() && input[i..i + key.len()].eq_ignore_ascii_case(key) {
                let prev_ok = i == 0 || !is_host_ident_char(bytes[i - 1]);
                let after = bytes[i + key.len()];
                if prev_ok && (after == b'=' || after == b':' || after == b'"' || after == b'\'') {
                    matched_key = Some(&input[i..i + key.len()]);
                    break;
                }
            }
        }

        if let Some(key_slice) = matched_key {
            let mut pos = i + key_slice.len();
            // Optional closing quote on JSON key
            if pos < bytes.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                pos += 1;
            }
            while pos < bytes.len() && bytes[pos] == b' ' {
                pos += 1;
            }
            if pos < bytes.len() && (bytes[pos] == b'=' || bytes[pos] == b':') {
                let sep = bytes[pos] as char;
                pos += 1;
                while pos < bytes.len() && bytes[pos] == b' ' {
                    pos += 1;
                }
                if pos < bytes.len() {
                    out.push_str(key_slice);
                    out.push(sep);
                    if bytes[pos] == b'"' || bytes[pos] == b'\'' {
                        let quote = bytes[pos];
                        pos += 1;
                        while pos < bytes.len() && bytes[pos] != quote {
                            pos += 1;
                        }
                        if pos < bytes.len() && bytes[pos] == quote {
                            pos += 1;
                        }
                        out.push(quote as char);
                        out.push_str("[REDACTED]");
                        out.push(quote as char);
                        i = pos;
                        continue;
                    } else {
                        while pos < bytes.len() && is_secret_value_char(bytes[pos]) {
                            pos += 1;
                        }
                        out.push_str("[REDACTED]");
                        i = pos;
                        continue;
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

const fn is_secret_value_char(b: u8) -> bool {
    !matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'"' | b'\'' | b')' | b']' | b'}'
    )
}

fn is_sensitive_attribute_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("token")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("authorization")
        || lower.contains("cookie")
}

/// Stage 3b: Scrubs sensitive host filesystem paths (`/var/lib/...`, `/etc/...`, `/Users/...`,
/// `/home/...`, `/root/...`, `/private/var/...`) to `<path-redacted>`.
#[must_use]
pub fn scrub_host_paths(input: &str) -> String {
    const HOST_PREFIXES: &[&str] = &[
        "/var/lib/",
        "/var/log/",
        "/var/run/",
        "/etc/",
        "/Users/",
        "/home/",
        "/root/",
        "/private/var/",
        "/tmp/",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched = false;
        for &prefix in HOST_PREFIXES {
            if i + prefix.len() <= bytes.len()
                && input[i..i + prefix.len()].eq_ignore_ascii_case(prefix)
            {
                let prev_ok = i == 0 || !is_path_char(bytes[i - 1]);
                if prev_ok {
                    let mut end = i + prefix.len();
                    while end < bytes.len() && is_path_char(bytes[end]) {
                        end += 1;
                    }
                    out.push_str("<path-redacted>");
                    i = end;
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Trims absolute or multi-segment filesystem paths in `input` to keep only the last 2 segments
/// prefixed with `.../` (e.g. `/a/b/c/d.rs` -> `.../c/d.rs`,
/// `/var/lib/muobserve/db/muobserve.duckdb` -> `.../db/muobserve.duckdb`).
#[must_use]
pub fn trim_path_last_two_segments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'/' && (i == 0 || !is_path_char(bytes[i - 1])) {
            // Skip URL schemes like http:// or https://
            if i > 0 && bytes[i - 1] == b':' {
                out.push('/');
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                out.push('/');
                i += 1;
                continue;
            }
            let mut end = i + 1;
            while end < bytes.len() && is_path_char(bytes[end]) {
                end += 1;
            }
            let candidate = &input[i..end];
            // Strip trailing punctuation like '.' or ':'
            let trimmed_cand = candidate.trim_end_matches(['.', ':', ')']);
            let trim_len = trimmed_cand.len();
            let segments: Vec<&str> = trimmed_cand.split('/').filter(|s| !s.is_empty()).collect();
            if segments.len() >= 3 {
                let seg1 = segments[segments.len() - 2];
                let seg2 = segments[segments.len() - 1];
                out.push_str(&format!(".../{seg1}/{seg2}"));
                i += trim_len;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

const fn is_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')
}

#[cfg(test)]
pub(crate) static HOSTNAME_ALIAS_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) struct ScopedAliasEnv {
    _guard: std::sync::MutexGuard<'static, ()>,
    saved: Vec<(&'static str, Option<String>)>,
}

#[cfg(test)]
impl ScopedAliasEnv {
    const KEYS: &[&'static str] = &[
        "MU_OBSERVABLE_HUB_HOSTNAME_ALIASES",
        "MU_OBSERVABLE_HOSTNAME_ALIASES",
        "MUOBSERVE_HOSTNAME_ALIASES",
        "MU_CD_CONTROLLER_NODE_MAP",
        "MUCONDE_NODE_MAP",
    ];

    pub(crate) fn acquire_cleared() -> Self {
        let guard = HOSTNAME_ALIAS_ENV_LOCK.lock().expect("alias env lock");
        let saved = Self::KEYS
            .iter()
            .map(|&k| (k, std::env::var(k).ok()))
            .collect();
        for &k in Self::KEYS {
            std::env::remove_var(k);
        }
        Self {
            _guard: guard,
            saved,
        }
    }
}

#[cfg(test)]
impl Drop for ScopedAliasEnv {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_HOST_P: &str = "test-worker-riscv";
    const TEST_HOST_E: &str = "test-host-alpha";
    const TEST_HOST_R: &str = "test-host-beta";
    const TEST_DOMAIN_SUFFIX: &str = ".corp.internal";

    fn test_ip() -> String {
        format!("{}.{}.100.50", 192, 168)
    }

    fn test_ip_pre() -> String {
        format!("{}.{}.", 192, 168)
    }

    fn test_ip2() -> String {
        format!("{}.{}.100.55", 192, 168)
    }

    fn init_test_aliases() -> ScopedAliasEnv {
        let guard = ScopedAliasEnv::acquire_cleared();
        std::env::set_var(
            "MUOBSERVE_HOSTNAME_ALIASES",
            "test-host-alpha:node-a,test-host-beta:node-b,test-worker-riscv:worker-riscv64",
        );
        guard
    }

    #[test]
    fn test_stage1_hostname_and_domain_aliasing() {
        let _guard = init_test_aliases();
        let p = TEST_HOST_P;
        let e = TEST_HOST_E;
        let r = TEST_HOST_R;
        let d = TEST_DOMAIN_SUFFIX;

        assert_eq!(alias_internal_hostnames(e), "node-a");
        assert_eq!(alias_internal_hostnames(r), "node-b");
        assert_eq!(alias_internal_hostnames(p), "worker-riscv64");
        assert_eq!(
            alias_internal_hostnames(&format!("connecting to {e}{d} and {p}{d} from {r}")),
            "connecting to node-a.example.invalid and worker-riscv64.example.invalid from node-b"
        );
        assert_eq!(fqdn_to_shortname(&format!("worker{d}")), "worker");
        assert_eq!(fqdn_to_shortname(&format!("api.ci{d}")), "api");
        assert_eq!(fqdn_to_shortname(&format!("{e}{d}")), "node-a");
        assert_eq!(fqdn_to_shortname(&format!("{p}{d}")), "worker-riscv64");
    }

    #[test]
    fn test_stage2_ipv4_rfc5737_and_third_octet_masking() {
        let ip = test_ip();
        let ip_pre = test_ip_pre();

        assert_eq!(mask_ipv4_third_octet(&ip), format!("{ip_pre}###.50"));
        assert_eq!(
            mask_ipv4_third_octet("peer=10.0.42.9:9443"),
            "peer=10.0.###.9:9443"
        );

        let a1 = anonymize_ipv4_rfc5737(&ip);
        let a2 = anonymize_ipv4_rfc5737(&ip);
        assert_eq!(a1, a2, "RFC 5737 mapping must be deterministic");
        assert!(
            a1.starts_with("192.0.2."),
            "Expected TEST-NET-1 192.0.2.x, got {a1}"
        );
        assert!(!a1.contains(&ip_pre));

        for priv_ip in &[
            "10.1.2.3",
            "172.16.5.4",
            "172.31.255.1",
            "127.0.0.1",
            "169.254.10.20",
        ] {
            let anon = anonymize_ipv4_rfc5737(priv_ip);
            assert!(
                anon.starts_with("192.0.2."),
                "Private IP {priv_ip} did not map to 192.0.2.x: {anon}"
            );
        }
    }

    #[test]
    fn test_stage3_secrets_tokens_and_paths() {
        assert_eq!(trim_path_last_two_segments("/a/b/c/d.rs"), ".../c/d.rs");
        assert_eq!(
            trim_path_last_two_segments("db=/var/lib/muobserve/db/muobserve.duckdb ready"),
            "db=.../db/muobserve.duckdb ready"
        );
        assert_eq!(
            trim_path_last_two_segments("file /Users/user/repo/src/main.rs:42"),
            "file .../src/main.rs:42"
        );

        let _guard = init_test_aliases();
        let redactor = PrivacyRedactor::new();
        let e = TEST_HOST_E;
        let d = TEST_DOMAIN_SUFFIX;
        let ip = test_ip();
        let dirty = format!("host={e}{d} ip={ip} auth=Bearer eyJhbGciOiJIUzI1NiJ9 pat=ghp_1234567890abcdef gl=glpat-xyz987654 db=/var/lib/muobserve/db/hot.duckdb cfg=/etc/muobserve/tls/server.key home=/Users/alice/.ssh/id_ed25519");
        let clean = redactor.redact_str(&dirty);

        assert!(!clean.contains(e));
        assert!(!clean.contains(d));
        assert!(!clean.contains(&ip));
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!clean.contains("ghp_1234567890abcdef"));
        assert!(!clean.contains("glpat-xyz987654"));
        assert!(!clean.contains("/var/lib/"));
        assert!(!clean.contains("/etc/"));
        assert!(!clean.contains("/Users/"));
        assert!(clean.contains("node-a.example.invalid"));
        assert!(clean.contains("192.0.2."));
        assert!(clean.contains("[REDACTED]"));
        assert!(clean.contains("<path-redacted>"));
    }

    #[test]
    fn test_property_zero_leakage_across_arbitrary_corpus_and_json_dtos() {
        let _guard = init_test_aliases();
        let redactor = PrivacyRedactor::new();
        let p = TEST_HOST_P;
        let e = TEST_HOST_E;
        let r = TEST_HOST_R;
        let d = TEST_DOMAIN_SUFFIX;
        let ip = test_ip();
        let ip_pre = test_ip_pre();
        let ip2 = test_ip2();

        let s1 = format!("ssh root@{e}{d} -i /home/admin/.ssh/id_rsa");
        let s2 = format!("worker {p} ({ip2}) connected to {r}{d} (10.20.30.40)");
        let s3 = "Authorization: Bearer secret_jwt_token_value_12345".to_string();
        let s4 = "github_pat_11AABBCCDDEEFF001122334455 and glpat-secretgitlabtoken".to_string();
        let s5 =
            "panic at /Users/developer/workspace/MuObserve/src/main.rs:99 on 127.0.0.1".to_string();
        let s6 =
            "reading /etc/action-runner/webhook.secret and /var/lib/muobserve/parquet/part.parquet"
                .to_string();

        let seeds = [s1, s2, s3, s4, s5, s6];

        for sample in &seeds {
            let scrubbed = redactor.redact_str(sample);
            for forbidden in &[
                e,
                r,
                p,
                d,
                ip_pre.as_str(),
                "10.20.30.40",
                "127.0.0.1",
                "secret_jwt_token",
                "github_pat_",
                "glpat-",
                "/Users/",
                "/home/",
                "/etc/",
                "/var/lib/",
            ] {
                assert!(
                    !scrubbed
                        .to_ascii_lowercase()
                        .contains(&forbidden.to_ascii_lowercase()),
                    "Forbidden substring '{forbidden}' leaked in scrubbed output: '{scrubbed}'"
                );
            }

            let masked = sanitize_console_value(sample);
            for forbidden in &[
                e,
                r,
                p,
                d,
                ip2.as_str(),
                "secret_jwt_token",
                "github_pat_",
                "glpat-",
            ] {
                assert!(
                    !masked
                        .to_ascii_lowercase()
                        .contains(&forbidden.to_ascii_lowercase()),
                    "Forbidden substring '{forbidden}' leaked in masked output: '{masked}'"
                );
            }
        }

        let mut dto = json!({
            "host.name": format!("{p}{d}"),
            "peer.ip": &ip,
            "authorization": "Bearer supersecret",
            "db.path": "/var/lib/muobserve/db/muobserve.duckdb",
            "nested": {
                "api_key": "sk-live-99999999",
                "message": format!("connected to {e}{d} at 172.16.0.9")
            }
        });
        redactor.redact_json_value(&mut dto);
        let serialized = serde_json::to_string(&dto).unwrap();
        assert!(!serialized.contains(p));
        assert!(!serialized.contains(e));
        assert!(!serialized.contains(d));
        assert!(!serialized.contains(&ip));
        assert!(!serialized.contains("172.16.0.9"));
        assert!(!serialized.contains("supersecret"));
        assert!(!serialized.contains("sk-live-99999999"));
        assert!(!serialized.contains("/var/lib/"));
        assert_eq!(dto["host.name"], "worker-riscv64");
        assert_eq!(dto["authorization"], "[REDACTED]");
        assert_eq!(dto["nested"]["api_key"], "[REDACTED]");
    }

    #[test]
    fn test_canonical_hub_hostname_aliases_env_precedence() {
        let _guard = ScopedAliasEnv::acquire_cleared();

        std::env::set_var("MUOBSERVE_HOSTNAME_ALIASES", "internal-host-1:legacy-node");
        assert_eq!(alias_internal_hostnames("internal-host-1"), "legacy-node");

        std::env::set_var(
            "MU_OBSERVABLE_HUB_HOSTNAME_ALIASES",
            "internal-host-1:canonical-node",
        );
        assert_eq!(
            alias_internal_hostnames("internal-host-1"),
            "canonical-node"
        );
    }

    #[test]
    fn test_reverse_hostname_aliases_and_sensitive_oracle_token_guard() {
        let _guard = ScopedAliasEnv::acquire_cleared();
        std::env::set_var(
            "MU_OBSERVABLE_HUB_HOSTNAME_ALIASES",
            "raw-alpha:node-a,raw-beta.corp.internal:node-b,worker-riscv64:worker-riscv64",
        );

        assert_eq!(
            reverse_hostname_aliases_for_token("node-a"),
            vec!["raw-alpha".to_string()]
        );
        assert_eq!(
            reverse_hostname_aliases_for_token("node-a.example.invalid"),
            vec!["raw-alpha".to_string()]
        );
        assert_eq!(
            reverse_hostname_aliases_for_token("node-b"),
            vec!["raw-beta.corp.internal".to_string(), "raw-beta".to_string()]
        );
        assert!(
            reverse_hostname_aliases_for_token("worker-riscv64").is_empty(),
            "identity mapping k == v must not emit redundant reverse lookup"
        );

        for blocked in [
            "raw-alpha",
            "raw-alpha.example.invalid",
            "raw-beta",
            "raw-beta.corp.internal",
            "host.internal",
            "box.local",
            "ghp_secret123",
            "github_pat_123",
            "glpat-abc123",
            "sk-live-999",
            "ak_prod_001",
            "token=ghp_secret123",
            "svc:raw-alpha",
        ] {
            assert!(
                is_sensitive_or_oracle_query_token(blocked),
                "expected oracle guard to reject '{blocked}'"
            );
        }

        for allowed in [
            "node-a",
            "node-a.example.invalid",
            "node-b",
            "worker-riscv64",
            "internal",
            "localhost",
            "task-1",
            "token",
            "svc:muregist",
        ] {
            assert!(
                !is_sensitive_or_oracle_query_token(allowed),
                "expected oracle guard to allow '{allowed}'"
            );
        }
    }

    #[test]
    fn test_secrets_only_mode_scrubs_credentials_but_preserves_paths_and_ips() {
        let _guard = init_test_aliases();
        let raw = "cargo build failed at /Users/builder/workspace/src/main.rs:42 on 10.20.30.40 (host test-host-alpha.corp.internal) uri=/var/lib/mu-ci/work/crate/Cargo.toml Authorization: Bearer secret-jwt-xyz token=ghp_abc123";

        let full = PrivacyRedactor::for_unredacted_read(false);
        let masked = full.redact_str(raw);
        assert!(masked.contains("<path-redacted>"));
        assert!(!masked.contains("/Users/builder/workspace/src/main.rs"));
        assert!(!masked.contains("/var/lib/mu-ci/work/crate/Cargo.toml"));
        assert!(!masked.contains("10.20.30.40"));
        assert!(!masked.contains("test-host-alpha"));
        assert!(!masked.contains("secret-jwt-xyz"));
        assert!(!masked.contains("ghp_abc123"));

        let unredacted = PrivacyRedactor::for_unredacted_read(true);
        let kept = unredacted.redact_str(raw);
        assert!(kept.contains("/Users/builder/workspace/src/main.rs:42"));
        assert!(kept.contains("/var/lib/mu-ci/work/crate/Cargo.toml"));
        assert!(kept.contains("10.20.30.40"));
        assert!(kept.contains("test-host-alpha.corp.internal"));
        assert!(!kept.contains("secret-jwt-xyz"));
        assert!(!kept.contains("ghp_abc123"));
        assert!(kept.contains("[REDACTED]"));
        assert!(kept.contains("token=[REDACTED]"));

        // Attributes JSON in SecretsOnly mode still redacts sensitive keys while preserving paths
        let attrs = unredacted.redact_attributes_json(
            r#"{"file":"/Users/builder/src/lib.rs","api_key":"topsecret","host.name":"test-host-alpha.corp.internal"}"#,
        );
        assert_eq!(attrs["file"], json!("/Users/builder/src/lib.rs"));
        assert_eq!(attrs["api_key"], json!("[REDACTED]"));
        assert_eq!(attrs["host.name"], json!("test-host-alpha.corp.internal"));
    }
}
