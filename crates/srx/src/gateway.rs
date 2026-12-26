//! Offline `srx gateway` subcommands for route attestation verification and header inspection.

use clap::{Args, Subcommand};
use serde::Serialize;
use srx_policy::gateway::{
    MAX_ROUTE_ATTESTATION_HEADER_BYTES, evaluate_pack_job_admission, format_attestation_ext_jcs,
    verify_route_attestation_header,
};
use srx_proto::{
    GatewayMode, GatewayResponseMeta, HDR_SRX_COST_MICROS, HDR_SRX_LIMIT_KIND,
    HDR_SRX_QUOTA_REMAINING_MICROS, HDR_SRX_QUOTA_RESET_AT, HDR_SRX_QUOTA_STATE,
    HDR_SRX_ROUTE_ATTESTATION, HDR_SRX_STICKY_HIT, HDR_SRX_UPSTREAM_PROVIDER,
    HDR_SRX_ZDR_ASSURANCE, QuotaBackpressureState, QuotaWindowKind, ZdrAssurance,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const MAX_HEADER_FILE_BYTES: usize = 64 * 1024;
const MAX_HEADER_LINES: usize = 256;
const MAX_GATEWAY_PROBE_URL_BYTES: usize = 2048;
const MAX_GATEWAY_PROBE_JSON_BYTES: usize = 64 * 1024;
const MAX_GATEWAY_METRICS_BYTES: usize = 256 * 1024;

struct ProbeTempDir(PathBuf);

impl ProbeTempDir {
    fn create() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("srx-gw-probe-{}", uuid::Uuid::now_v7()));
        #[cfg(unix)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| format!("create private gateway probe dir failed: {e}"))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ProbeTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Boxed arguments for `srx gateway probe` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct GatewayProbeArgs {
    /// Base HTTPS URL of the srx-gateway instance (e.g. https://api.sharbh.dev).
    #[arg(long)]
    pub base_url: String,
    /// Endpoint to probe (healthz, readyz, metrics, or all).
    #[arg(long, default_value = "readyz")]
    pub endpoint: String,
    /// Outbound egress tier (airgap_local, lan_vpn_mesh, internet_relay).
    #[arg(long, default_value = "airgap_local")]
    pub egress_tier: String,
    /// Allow RFC 1918 LAN IPs (valid only with --egress-tier lan_vpn_mesh).
    #[arg(long)]
    pub allow_lan_rfc1918: bool,
    /// Optional explicit path to the isolated srx-proxy binary.
    #[arg(long)]
    pub proxy_bin: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum GatewayAction {
    /// Verify a Base64 x-srx-route-attestation header against a pinned Ed25519 key.
    VerifyAttestation {
        /// Raw Base64 header value (mutually exclusive with --header-file).
        #[arg(long)]
        header: Option<String>,
        /// Regular file containing the Base64 header value (<= 8 KiB).
        #[arg(long)]
        header_file: Option<PathBuf>,
        /// Key ID pinned in UserGlobal trusted_gateway_keys (optional with --config).
        #[arg(long)]
        key_id: Option<String>,
        /// Exact 64-character lowercase hex Ed25519 verifying key (optional with --config).
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional UserGlobal TOML config loading [llm.gateway] trusted and revoked keys.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Repeatable revoked key ID.
        #[arg(long = "revoked-key")]
        revoked_keys: Vec<String>,
        /// Optional expected request ID to bind the attestation.
        #[arg(long)]
        request_id: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Evaluate metered or pack job admission limits offline.
    CheckAdmission {
        /// Gateway billing mode (metered or pack).
        #[arg(long)]
        mode: String,
        /// Mark the request as a bulk Refinery or DarkFactory fan-out wave.
        #[arg(long)]
        bulk_wave: bool,
        /// Number of currently active concurrent streams.
        #[arg(long, default_value_t = 0)]
        active_streams: u32,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Parse canonical x-srx-* HTTP response headers into GatewayResponseMeta.
    ParseHeaders {
        /// Repeatable "Name: Value" HTTP header line.
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Optional regular file containing HTTP response headers (<= 64 KiB).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional pinned key ID to verify x-srx-route-attestation when present.
        #[arg(long)]
        key_id: Option<String>,
        /// Optional pinned Ed25519 public key hex to verify x-srx-route-attestation.
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional UserGlobal TOML config loading [llm.gateway] trusted and revoked keys.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Repeatable revoked key ID.
        #[arg(long = "revoked-key")]
        revoked_keys: Vec<String>,
        /// Optional expected request ID when verifying x-srx-route-attestation.
        #[arg(long)]
        request_id: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Validate UserGlobal [llm.gateway] config, optional OrgMdm tightening, and optional repo denial.
    CheckConfig {
        /// Path to UserGlobal TOML config file (<= 64 KiB).
        #[arg(long)]
        config: PathBuf,
        /// Optional path to OrgMdm TOML policy file (<= 64 KiB).
        #[arg(long)]
        org_mdm: Option<PathBuf>,
        /// Optional path to repo .srx/config.toml to verify zero [llm.gateway] overrides (<= 64 KiB).
        #[arg(long)]
        repo_config: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Probe live srx-gateway /healthz, /readyz, or /metrics strictly via isolated srx-proxy.
    Probe(Box<GatewayProbeArgs>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewayProbeEndpoint {
    Healthz,
    Readyz,
    Metrics,
}

impl GatewayProbeEndpoint {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "healthz" => Ok(Self::Healthz),
            "readyz" => Ok(Self::Readyz),
            "metrics" => Ok(Self::Metrics),
            other => Err(format!(
                "unknown probe endpoint '{other}' (expected healthz, readyz, or metrics)"
            )),
        }
    }

    const fn path(self) -> &'static str {
        match self {
            Self::Healthz => "/healthz",
            Self::Readyz => "/readyz",
            Self::Metrics => "/metrics",
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Healthz => "healthz",
            Self::Readyz => "readyz",
            Self::Metrics => "metrics",
        }
    }

    const fn max_bytes(self) -> usize {
        match self {
            Self::Healthz | Self::Readyz => MAX_GATEWAY_PROBE_JSON_BYTES,
            Self::Metrics => MAX_GATEWAY_METRICS_BYTES,
        }
    }
}

#[derive(Debug, Serialize)]
struct GatewayProbeSummary {
    ok: bool,
    endpoint: &'static str,
    url: String,
    final_origin: String,
    bytes_read: u64,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ready: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    degraded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantined: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requests_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_failovers_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passive_quarantines_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requests_rate_limited_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requests_tpm_limited_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requests_model_denied_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_reloads_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_reloads_failed_total: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    quarantined_providers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_connections: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_latency_ms_sum: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_latency_ms_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_latency_ms_avg: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_latency_ms_p95_le: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_pool_hits_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_pool_misses_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metered_billed_micros_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_active_streams: Option<u64>,
}

#[derive(Debug, Serialize)]
struct GatewayProbeAllSummary {
    ok: bool,
    endpoint: &'static str,
    base_url: String,
    healthz: GatewayProbeSummary,
    readyz: GatewayProbeSummary,
    metrics: GatewayProbeSummary,
}

struct GatewayProbeParams<'a> {
    base_url: &'a str,
    endpoint: &'a str,
    egress_tier: &'a str,
    allow_lan_rfc1918: bool,
}

#[derive(Debug, Serialize)]
struct VerifyAttestationOutput {
    ok: bool,
    key_id: String,
    payload: srx_proto::RouteAttestationPayload,
    ext_jcs: String,
}

#[derive(Debug, Serialize)]
struct AdmissionOutput {
    allowed: bool,
    mode: String,
    bulk_wave: bool,
    active_streams: u32,
    error: Option<String>,
}

fn read_regular_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(crate::audit::is_unsafe_path_char)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{label} path '{}' is empty, traverses '..', or contains control/BiDi characters",
            path.display()
        ));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} size {} exceeds limit {max_bytes}",
            meta.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {label} {}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened {label} {}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("{label} {} changed during open", path.display()));
        }
    }
    let mut out = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read {label} {}: {e}", path.display()))?;
    if out.len() > max_bytes {
        return Err(format!(
            "{label} size {} exceeds limit {max_bytes}",
            out.len()
        ));
    }
    Ok(out)
}

fn parse_gateway_mode(raw: &str) -> Result<GatewayMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "metered" => Ok(GatewayMode::Metered),
        "pack" => Ok(GatewayMode::Pack),
        other => Err(format!(
            "unknown gateway mode '{other}' (expected metered or pack)"
        )),
    }
}

fn parse_zdr_assurance(raw: &str) -> Option<ZdrAssurance> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "contractual_dpa_pinned" | "contractualdpapinned" => {
            Some(ZdrAssurance::ContractualDpaPinned)
        }
        "self_reported_aggregator" | "selfreportedaggregator" => {
            Some(ZdrAssurance::SelfReportedAggregator)
        }
        "unverified" => Some(ZdrAssurance::Unverified),
        _ => None,
    }
}

fn parse_quota_state(raw: &str) -> Option<QuotaBackpressureState> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "green" => Some(QuotaBackpressureState::Green),
        "amber" => Some(QuotaBackpressureState::Amber),
        "red" => Some(QuotaBackpressureState::Red),
        _ => None,
    }
}

fn parse_limit_kind(raw: &str) -> Option<QuotaWindowKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "burst" => Some(QuotaWindowKind::Burst),
        "rolling_5h" | "rolling5h" | "5h" => Some(QuotaWindowKind::Rolling5h),
        "rolling_7d" | "rolling7d" | "7d" => Some(QuotaWindowKind::Rolling7d),
        "rolling_30d" | "rolling30d" | "30d" => Some(QuotaWindowKind::Rolling30d),
        _ => None,
    }
}

fn parse_header_lines(lines: &[String]) -> Result<GatewayResponseMeta, String> {
    if lines.len() > MAX_HEADER_LINES {
        return Err(format!(
            "header count {} exceeds limit {MAX_HEADER_LINES}",
            lines.len()
        ));
    }
    let mut meta = GatewayResponseMeta::default();
    for line in lines {
        if line.chars().any(crate::audit::is_unsafe_path_char) {
            return Err("header line contains control or invisible/BiDi characters".to_owned());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HTTP/") {
            continue;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match key.as_str() {
            HDR_SRX_UPSTREAM_PROVIDER => meta.upstream_provider = Some(val.to_owned()),
            HDR_SRX_STICKY_HIT => {
                meta.sticky_hit = match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                };
            }
            HDR_SRX_ZDR_ASSURANCE => meta.zdr_assurance = parse_zdr_assurance(val),
            HDR_SRX_COST_MICROS => meta.cost_micros = val.parse::<u64>().ok(),
            HDR_SRX_QUOTA_REMAINING_MICROS => meta.quota_remaining_micros = val.parse::<u64>().ok(),
            HDR_SRX_QUOTA_RESET_AT => meta.quota_reset_at_secs = val.parse::<i64>().ok(),
            HDR_SRX_QUOTA_STATE => meta.quota_state = parse_quota_state(val),
            HDR_SRX_LIMIT_KIND => meta.limit_kind = parse_limit_kind(val),
            HDR_SRX_ROUTE_ATTESTATION => {
                if meta.route_attestation_raw.is_some() {
                    return Err("duplicate x-srx-route-attestation header".to_owned());
                }
                if val.is_empty() || val.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES {
                    return Err("invalid or oversized x-srx-route-attestation header".to_owned());
                }
                meta.route_attestation_raw = Some(val.to_owned());
            }
            _ => {}
        }
    }
    Ok(meta)
}

fn load_header_value(
    header: Option<String>,
    header_file: Option<PathBuf>,
) -> Result<String, String> {
    match (header, header_file) {
        (Some(val), None) => {
            let trimmed = val.trim();
            if trimmed.len() > MAX_ROUTE_ATTESTATION_HEADER_BYTES {
                return Err(format!(
                    "attestation header size {} exceeds limit {MAX_ROUTE_ATTESTATION_HEADER_BYTES}",
                    trimmed.len()
                ));
            }
            if trimmed.chars().any(crate::audit::is_unsafe_path_char) {
                return Err(
                    "attestation header contains control or invisible/BiDi characters".to_owned(),
                );
            }
            Ok(trimmed.to_owned())
        }
        (None, Some(path)) => {
            let bytes = read_regular_bounded(
                &path,
                MAX_ROUTE_ATTESTATION_HEADER_BYTES,
                "attestation header",
            )?;
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("attestation header is not valid UTF-8: {e}"))?;
            let trimmed = text.trim();
            if trimmed.chars().any(crate::audit::is_unsafe_path_char) {
                return Err(
                    "attestation header contains control or invisible/BiDi characters".to_owned(),
                );
            }
            Ok(trimmed.to_owned())
        }
        _ => Err("set strictly one of --header or --header-file".to_owned()),
    }
}

fn build_gateway_probe_url(
    base_url: &str,
    endpoint: GatewayProbeEndpoint,
) -> Result<String, String> {
    if base_url.is_empty()
        || base_url.len() > MAX_GATEWAY_PROBE_URL_BYTES
        || base_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::audit::is_unsafe_path_char(c))
    {
        return Err("gateway --base-url is empty, too long, or contains invalid characters".into());
    }
    if base_url.contains('?') || base_url.contains('#') || base_url.contains('\\') {
        return Err("gateway --base-url must not contain query, fragment, or backslash".into());
    }
    if !base_url.starts_with("https://") {
        return Err("gateway --base-url must use https:// scheme".into());
    }
    let trimmed = base_url.trim_end_matches('/');
    let full = format!("{trimmed}{}", endpoint.path());
    let _ = crate::hub::parse_https_allow_rule(&full)?;
    Ok(full)
}

fn extract_prometheus_value_token<'a>(line: &'a str, metric_name: &str) -> Option<&'a str> {
    let mut rest = line.strip_prefix(metric_name)?;
    if rest.starts_with('{') {
        let mut chars = rest.char_indices().skip(1);
        let mut in_quotes = false;
        let mut escaped = false;
        let mut close_idx = None;
        for (idx, ch) in chars.by_ref() {
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
            } else if ch == '"' {
                in_quotes = true;
            } else if ch == '}' {
                close_idx = Some(idx);
                break;
            }
        }
        let end = close_idx?;
        rest = &rest[end + 1..];
    }
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    rest.split_ascii_whitespace().next()
}

fn extract_prometheus_label(line: &str, metric_name: &str, target_key: &str) -> Option<String> {
    let rest = line.strip_prefix(metric_name)?;
    let labels_rest = rest.strip_prefix('{')?;
    let mut chars = labels_rest.char_indices();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut close_idx = None;
    for (idx, ch) in chars.by_ref() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '}' {
            close_idx = Some(idx);
            break;
        }
    }
    let inner = &labels_rest[..close_idx?];
    let mut pos = 0usize;
    let bytes = inner.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b',') {
            pos += 1;
        }
        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' {
            pos += 1;
        }
        let key = inner.get(key_start..pos)?.trim();
        if pos >= bytes.len() {
            break;
        }
        pos += 1; // skip '='
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'"') {
            break;
        }
        pos += 1; // skip opening '"'
        let mut val = String::new();
        let mut val_chars = inner[pos..].char_indices();
        let mut end_rel = None;
        while let Some((rel, ch)) = val_chars.next() {
            if ch == '\\' {
                if let Some((_, esc)) = val_chars.next() {
                    match esc {
                        '\\' => val.push('\\'),
                        '"' => val.push('"'),
                        'n' => val.push('\n'),
                        other => val.push(other),
                    }
                } else {
                    return None;
                }
            } else if ch == '"' {
                end_rel = Some(rel + 1);
                break;
            } else {
                val.push(ch);
            }
        }
        pos += end_rel?;
        if key == target_key {
            if val.is_empty()
                || val.len() > 128
                || val.chars().any(crate::audit::is_unsafe_path_char)
            {
                return None;
            }
            return Some(val);
        }
    }
    None
}

fn extract_prometheus_provider_label(line: &str, metric_name: &str) -> Option<String> {
    extract_prometheus_label(line, metric_name, "provider")
}

fn parse_prometheus_bucket_le_ms(raw: &str) -> Option<u64> {
    if let Ok(v) = raw.parse::<u64>() {
        return Some(v);
    }
    let val = raw.parse::<f64>().ok()?;
    if !val.is_finite() || val < 0.0 || val.fract() != 0.0 || val > u64::MAX as f64 {
        return None;
    }
    Some(val as u64)
}

fn parse_prometheus_quarantined_token(token: &str) -> bool {
    if let Ok(val) = token.parse::<u64>() {
        return val != 0;
    }
    match token.parse::<f64>() {
        Ok(val) if val.is_finite() => val != 0.0,
        _ => true,
    }
}

fn run_gateway_probe_with<F>(
    params: &GatewayProbeParams<'_>,
    fetcher: F,
) -> Result<GatewayProbeSummary, String>
where
    F: FnOnce(
        &Path,
        &crate::hub::ProxyHubFetchSpec,
    ) -> Result<crate::hub::ProxyFetchSummary, String>,
{
    let endpoint = GatewayProbeEndpoint::parse(params.endpoint)?;
    let tier = crate::hub::parse_hub_egress_tier(params.egress_tier, params.allow_lan_rfc1918)?;
    let probe_url = build_gateway_probe_url(params.base_url, endpoint)?;
    let mut allow_rule = crate::hub::parse_https_allow_rule(&probe_url)?;
    allow_rule.max_redirects = 0;

    let probe_dir = ProbeTempDir::create()?;
    let staged_path = probe_dir.path().join("response.body");
    let spec = crate::hub::ProxyHubFetchSpec {
        mode: "artifact",
        egress_tier: tier,
        allow_lan_rfc1918: params.allow_lan_rfc1918,
        pqc_strict_tls: false,
        allowlist: vec![allow_rule],
        redirect_host_allowlist: Vec::new(),
        max_redirects: 0,
        auth_bearer_env: None,
        url: probe_url.clone(),
        dest_path: staged_path.to_string_lossy().into_owned(),
        max_bytes: Some(endpoint.max_bytes() as u64),
        expected_sha256: None,
        expected_bytes: None,
        chunk_size: None,
        chunk_sha256s: Vec::new(),
        piece_length: None,
        piece_hashes: Vec::new(),
        expected_merkle_root: None,
    };

    let fetched = fetcher(probe_dir.path(), &spec)?;
    if fetched.mode != "artifact" {
        return Err(format!(
            "srx-proxy returned unexpected probe mode '{}'",
            fetched.mode
        ));
    }
    if fetched.redirects_followed != 0 {
        return Err(format!(
            "gateway probe refused redirect (redirects_followed={})",
            fetched.redirects_followed
        ));
    }
    let raw_bytes =
        read_regular_bounded(&staged_path, endpoint.max_bytes(), "gateway probe response")?;
    if fetched.bytes_written != raw_bytes.len() as u64 {
        return Err(format!(
            "gateway probe byte count mismatch: proxy reported {}, read {}",
            fetched.bytes_written,
            raw_bytes.len()
        ));
    }
    let actual_sha256 = srx_policy::sha256_hex_lower(&raw_bytes);
    if fetched.sha256 != actual_sha256 {
        return Err(format!(
            "gateway probe sha256 mismatch: proxy reported {}, computed {actual_sha256}",
            fetched.sha256
        ));
    }

    let mut summary = GatewayProbeSummary {
        ok: false,
        endpoint: endpoint.as_str(),
        url: probe_url,
        final_origin: fetched.final_origin,
        bytes_read: fetched.bytes_written,
        sha256: fetched.sha256,
        status: None,
        ready: None,
        degraded: None,
        quarantined: None,
        upstream_provider: None,
        metric_lines: None,
        requests_total: None,
        upstream_failovers_total: None,
        passive_quarantines_total: None,
        requests_rate_limited_total: None,
        requests_tpm_limited_total: None,
        requests_model_denied_total: None,
        config_reloads_total: None,
        config_reloads_failed_total: None,
        quarantined_providers: Vec::new(),
        active_connections: None,
        upstream_latency_ms_sum: None,
        upstream_latency_ms_count: None,
        upstream_latency_ms_avg: None,
        upstream_latency_ms_p95_le: None,
        upstream_pool_hits_total: None,
        upstream_pool_misses_total: None,
        metered_billed_micros_total: None,
        pack_active_streams: None,
    };

    match endpoint {
        GatewayProbeEndpoint::Healthz => {
            let val: serde_json::Value = serde_json::from_slice(&raw_bytes)
                .map_err(|e| format!("invalid /healthz JSON: {e}"))?;
            let status = val
                .get("status")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "/healthz response missing string 'status'".to_owned())?
                .to_owned();
            if status.is_empty()
                || status.len() > 64
                || status.chars().any(crate::audit::is_unsafe_path_char)
            {
                return Err("/healthz response contained invalid 'status'".to_owned());
            }
            let quarantined = val
                .get("quarantined")
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| "/healthz response missing boolean 'quarantined'".to_owned())?;
            summary.ok = status == "ok" && !quarantined;
            summary.status = Some(status);
            summary.quarantined = Some(quarantined);
        }
        GatewayProbeEndpoint::Readyz => {
            let val: serde_json::Value = serde_json::from_slice(&raw_bytes)
                .map_err(|e| format!("invalid /readyz JSON: {e}"))?;
            let ready = val
                .get("ready")
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| "/readyz response missing boolean 'ready'".to_owned())?;
            let upstream_provider = match val
                .get("upstream_provider")
                .and_then(serde_json::Value::as_str)
            {
                Some(p) => {
                    if p.len() > 128 || p.chars().any(crate::audit::is_unsafe_path_char) {
                        return Err(
                            "/readyz response contained invalid 'upstream_provider'".to_owned()
                        );
                    }
                    Some(p.to_owned())
                }
                None => None,
            };
            summary.upstream_provider = upstream_provider;
            summary.degraded = val.get("degraded").and_then(serde_json::Value::as_bool);
            summary.ok = ready;
            summary.ready = Some(ready);
        }
        GatewayProbeEndpoint::Metrics => {
            let text = std::str::from_utf8(&raw_bytes)
                .map_err(|e| format!("/metrics response is not valid UTF-8: {e}"))?;
            let mut metric_lines = 0usize;
            let mut finite_buckets: BTreeMap<u64, u64> = BTreeMap::new();
            let mut inf_bucket: Option<u64> = None;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                metric_lines += 1;
                if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_requests_total")
                {
                    summary.requests_total = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_upstream_failovers_total")
                {
                    summary.upstream_failovers_total = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_passive_quarantines_total")
                {
                    summary.passive_quarantines_total = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_requests_rate_limited_total",
                ) {
                    summary.requests_rate_limited_total = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_requests_tpm_limited_total",
                ) {
                    summary.requests_tpm_limited_total = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_requests_model_denied_total",
                ) {
                    summary.requests_model_denied_total = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_config_reloads_total")
                {
                    summary.config_reloads_total = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_config_reloads_failed_total",
                ) {
                    summary.config_reloads_failed_total = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_active_connections")
                {
                    summary.active_connections = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_upstream_latency_ms_sum")
                {
                    summary.upstream_latency_ms_sum = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_upstream_latency_ms_count")
                {
                    summary.upstream_latency_ms_count = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_upstream_latency_ms_bucket",
                ) && let Some(le_raw) = extract_prometheus_label(
                    trimmed,
                    "srx_gateway_upstream_latency_ms_bucket",
                    "le",
                ) {
                    let count = tok.parse::<u64>().map_err(|_| {
                        "/metrics histogram srx_gateway_upstream_latency_ms_bucket has non-integer count".to_owned()
                    })?;
                    if le_raw == "+Inf" {
                        if inf_bucket.replace(count).is_some() {
                            return Err(
                                "/metrics histogram srx_gateway_upstream_latency_ms_bucket has duplicate +Inf bucket"
                                    .to_owned(),
                            );
                        }
                    } else if let Some(le_ms) = parse_prometheus_bucket_le_ms(&le_raw) {
                        if finite_buckets.insert(le_ms, count).is_some() {
                            return Err(
                                "/metrics histogram srx_gateway_upstream_latency_ms_bucket has duplicate le bucket"
                                    .to_owned(),
                            );
                        }
                    } else {
                        return Err(
                            "/metrics histogram srx_gateway_upstream_latency_ms_bucket has invalid le bound"
                                .to_owned(),
                        );
                    }
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_upstream_pool_hits_total")
                {
                    summary.upstream_pool_hits_total = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_upstream_pool_misses_total",
                ) {
                    summary.upstream_pool_misses_total = tok.parse::<u64>().ok();
                } else if let Some(tok) = extract_prometheus_value_token(
                    trimmed,
                    "srx_gateway_metered_billed_micros_total",
                ) {
                    summary.metered_billed_micros_total = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_pack_active_streams")
                {
                    summary.pack_active_streams = tok.parse::<u64>().ok();
                } else if let Some(tok) =
                    extract_prometheus_value_token(trimmed, "srx_gateway_upstream_quarantined")
                {
                    let series_quarantined = parse_prometheus_quarantined_token(tok);
                    summary.quarantined =
                        Some(summary.quarantined.unwrap_or(false) || series_quarantined);
                    if series_quarantined
                        && summary.quarantined_providers.len() < 64
                        && let Some(prov) = extract_prometheus_provider_label(
                            trimmed,
                            "srx_gateway_upstream_quarantined",
                        )
                        && !summary.quarantined_providers.contains(&prov)
                    {
                        summary.quarantined_providers.push(prov);
                    }
                }
            }
            if metric_lines == 0 {
                return Err("/metrics response contained no Prometheus metric lines".to_owned());
            }
            if !finite_buckets.is_empty() || inf_bucket.is_some() {
                if inf_bucket.is_none() {
                    return Err(
                        "/metrics histogram srx_gateway_upstream_latency_ms_bucket missing +Inf bucket"
                            .to_owned(),
                    );
                }
                let mut prev = 0u64;
                for &count in finite_buckets.values() {
                    if count < prev {
                        return Err(
                            "/metrics histogram srx_gateway_upstream_latency_ms_bucket is non-monotonic"
                                .to_owned(),
                        );
                    }
                    prev = count;
                }
                if let Some(inf_count) = inf_bucket {
                    if inf_count < prev {
                        return Err(
                            "/metrics histogram srx_gateway_upstream_latency_ms_bucket is non-monotonic"
                                .to_owned(),
                        );
                    }
                    if let Some(total_count) = summary.upstream_latency_ms_count
                        && inf_count != total_count
                    {
                        return Err(
                            "/metrics histogram +Inf bucket does not match _count".to_owned()
                        );
                    }
                }
                let total = summary
                    .upstream_latency_ms_count
                    .or(inf_bucket)
                    .unwrap_or(0);
                if total > 0 {
                    for (&le_ms, &count) in &finite_buckets {
                        if u128::from(count).saturating_mul(100)
                            >= u128::from(total).saturating_mul(95)
                        {
                            summary.upstream_latency_ms_p95_le = Some(le_ms);
                            break;
                        }
                    }
                }
            }
            if let (Some(sum), Some(count)) = (
                summary.upstream_latency_ms_sum,
                summary.upstream_latency_ms_count,
            ) {
                if count == 0 && sum > 0 {
                    return Err(
                        "/metrics histogram srx_gateway_upstream_latency_ms has non-zero _sum with zero _count"
                            .to_owned(),
                    );
                }
                summary.upstream_latency_ms_avg = sum.checked_div(count);
            }
            summary.metric_lines = Some(metric_lines);
            summary.ok = !summary.quarantined.unwrap_or(false);
        }
    }

    Ok(summary)
}

fn run_gateway_probe_all_with<F>(
    base_url: &str,
    egress_tier: &str,
    allow_lan_rfc1918: bool,
    mut fetcher: F,
) -> Result<GatewayProbeAllSummary, String>
where
    F: FnMut(
        &Path,
        &crate::hub::ProxyHubFetchSpec,
    ) -> Result<crate::hub::ProxyFetchSummary, String>,
{
    let healthz = run_gateway_probe_with(
        &GatewayProbeParams {
            base_url,
            endpoint: "healthz",
            egress_tier,
            allow_lan_rfc1918,
        },
        &mut fetcher,
    )?;
    let readyz = run_gateway_probe_with(
        &GatewayProbeParams {
            base_url,
            endpoint: "readyz",
            egress_tier,
            allow_lan_rfc1918,
        },
        &mut fetcher,
    )?;
    let metrics = run_gateway_probe_with(
        &GatewayProbeParams {
            base_url,
            endpoint: "metrics",
            egress_tier,
            allow_lan_rfc1918,
        },
        &mut fetcher,
    )?;
    let ok = healthz.ok && readyz.ok && metrics.ok;
    Ok(GatewayProbeAllSummary {
        ok,
        endpoint: "all",
        base_url: base_url.to_owned(),
        healthz,
        readyz,
        metrics,
    })
}

struct ResolvedGatewayTrust {
    trusted_keys: BTreeMap<String, String>,
    revoked_keys: BTreeSet<String>,
    require_attestation: bool,
    configured: bool,
}

fn resolve_gateway_trust_store(
    config_path: Option<&Path>,
    key_id: Option<String>,
    pubkey: Option<String>,
    cli_revoked: Vec<String>,
) -> Result<ResolvedGatewayTrust, String> {
    if key_id.is_some() != pubkey.is_some() {
        return Err("pass both --key-id and --pubkey together".to_owned());
    }
    let mut trusted_keys = BTreeMap::new();
    let mut revoked_keys = BTreeSet::new();
    let mut require_attestation = false;
    let mut configured = false;

    if let Some(path) = config_path {
        let bytes = read_regular_bounded(path, MAX_HEADER_FILE_BYTES, "gateway config")?;
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("gateway config is not valid UTF-8: {e}"))?;
        let jcs =
            srx_kernel::toml_to_jcs(&text).map_err(|e| format!("invalid gateway config: {e}"))?;
        let llm_cfg = srx_kernel::ConfigResolver::resolve_llm(
            &srx_kernel::DefaultConfigResolver,
            None,
            None,
            None,
            Some(&jcs),
            false,
        )
        .map_err(|e| format!("invalid gateway config: {e}"))?;
        trusted_keys = llm_cfg.gateway.trusted_gateway_keys;
        revoked_keys = llm_cfg.gateway.revoked_gateway_keys;
        require_attestation = llm_cfg.gateway.require_attestation;
        configured = true;
    }

    if let (Some(kid), Some(pk)) = (key_id, pubkey) {
        trusted_keys.insert(kid, pk);
        configured = true;
    }

    revoked_keys.extend(cli_revoked);
    Ok(ResolvedGatewayTrust {
        trusted_keys,
        revoked_keys,
        require_attestation,
        configured,
    })
}

#[derive(Debug, Serialize)]
struct GatewayCheckConfigOutput {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<GatewayMode>,
    require_attestation: bool,
    trusted_key_ids: Vec<String>,
    revoked_key_ids: Vec<String>,
    active_key_count: usize,
    repo_config_checked: bool,
}

fn run_gateway_check_config(
    config: &Path,
    org_mdm: Option<&Path>,
    repo_config: Option<&Path>,
) -> Result<GatewayCheckConfigOutput, String> {
    let user_bytes = read_regular_bounded(config, MAX_HEADER_FILE_BYTES, "gateway config")?;
    let user_text = String::from_utf8(user_bytes)
        .map_err(|e| format!("gateway config is not valid UTF-8: {e}"))?;
    let user_jcs =
        srx_kernel::toml_to_jcs(&user_text).map_err(|e| format!("invalid gateway config: {e}"))?;

    let mdm_jcs = match org_mdm {
        Some(path) => {
            let bytes = read_regular_bounded(path, MAX_HEADER_FILE_BYTES, "org-mdm config")?;
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("org-mdm config is not valid UTF-8: {e}"))?;
            Some(
                srx_kernel::toml_to_jcs(&text)
                    .map_err(|e| format!("invalid org-mdm config: {e}"))?,
            )
        }
        None => None,
    };

    let (repo_llm_jcs, repo_sec_jcs) = match repo_config {
        Some(path) => {
            let bytes = read_regular_bounded(path, MAX_HEADER_FILE_BYTES, "repo config")?;
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("repo config is not valid UTF-8: {e}"))?;
            let llm_jcs =
                srx_kernel::toml_to_jcs(&text).map_err(|e| format!("invalid repo config: {e}"))?;
            let sec_jcs = srx_kernel::repo_config_toml_to_jcs(&text)
                .map_err(|e| format!("invalid repo config: {e}"))?;
            (Some(llm_jcs), Some(sec_jcs))
        }
        None => (None, None),
    };

    let llm_cfg = srx_kernel::ConfigResolver::resolve_llm(
        &srx_kernel::DefaultConfigResolver,
        mdm_jcs.as_deref(),
        None,
        repo_llm_jcs.as_deref(),
        Some(&user_jcs),
        repo_llm_jcs.is_some(),
    )
    .map_err(|e| format!("gateway config check failed: {e}"))?;

    if let Some(sec_jcs) = repo_sec_jcs {
        let _ = srx_kernel::ConfigResolver::resolve(
            &srx_kernel::DefaultConfigResolver,
            None,
            None,
            Some(&sec_jcs),
            Some("{}"),
            true,
        )
        .map_err(|e| format!("repo config check failed: {e}"))?;
    }

    let gw = llm_cfg.gateway;
    let active_key_count = gw
        .trusted_gateway_keys
        .keys()
        .filter(|k| !gw.revoked_gateway_keys.contains(*k))
        .count();
    if gw.require_attestation && active_key_count == 0 {
        return Err(
            "require_attestation is true but zero active trusted_gateway_keys remain (all missing or revoked)"
                .to_owned(),
        );
    }

    Ok(GatewayCheckConfigOutput {
        ok: true,
        base_url: gw.base_url,
        mode: gw.mode,
        require_attestation: gw.require_attestation,
        trusted_key_ids: gw.trusted_gateway_keys.into_keys().collect(),
        revoked_key_ids: gw.revoked_gateway_keys.into_iter().collect(),
        active_key_count,
        repo_config_checked: repo_config.is_some(),
    })
}

pub fn cmd_gateway(action: GatewayAction) -> ExitCode {
    match action {
        GatewayAction::VerifyAttestation {
            header,
            header_file,
            key_id,
            pubkey,
            config,
            revoked_keys,
            request_id,
            json,
        } => {
            let hdr_val = match load_header_value(header, header_file) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                    return ExitCode::FAILURE;
                }
            };
            let trust = match resolve_gateway_trust_store(
                config.as_deref(),
                key_id,
                pubkey,
                revoked_keys,
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                    return ExitCode::FAILURE;
                }
            };
            if trust.trusted_keys.is_empty() {
                eprintln!(
                    "error: provide --key-id and --pubkey, or --config with [llm.gateway.trusted_gateway_keys]"
                );
                return ExitCode::FAILURE;
            }
            match verify_route_attestation_header(
                &hdr_val,
                &trust.trusted_keys,
                &trust.revoked_keys,
                request_id.as_deref(),
            ) {
                Ok(att) => {
                    let ext_jcs = format_attestation_ext_jcs(&att);
                    if json {
                        let out = VerifyAttestationOutput {
                            ok: true,
                            key_id: att.key_id,
                            payload: att.payload,
                            ext_jcs,
                        };
                        match serde_json::to_string_pretty(&out) {
                            Ok(s) => println!("{s}"),
                            Err(e) => {
                                eprintln!(
                                    "error: serialize output: {}",
                                    crate::audit::sanitize_terminal_text(&e.to_string())
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        println!(
                            "gateway attestation verified: key_id={} provider={} model={} request_id={} cost_micros={}",
                            crate::audit::sanitize_terminal_text(&att.key_id),
                            crate::audit::sanitize_terminal_text(&att.payload.upstream_provider),
                            crate::audit::sanitize_terminal_text(&att.payload.model_id),
                            crate::audit::sanitize_terminal_text(&att.payload.request_id),
                            att.payload.cost_micros
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!(
                        "error: {}",
                        crate::audit::sanitize_terminal_text(&e.to_string())
                    );
                    ExitCode::FAILURE
                }
            }
        }
        GatewayAction::CheckAdmission {
            mode,
            bulk_wave,
            active_streams,
            json,
        } => {
            let parsed_mode = match parse_gateway_mode(&mode) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                    return ExitCode::FAILURE;
                }
            };
            let mode_label = match parsed_mode {
                GatewayMode::Metered => "metered",
                GatewayMode::Pack => "pack",
            };
            let res = evaluate_pack_job_admission(parsed_mode, bulk_wave, active_streams);
            let allowed = res.is_ok();
            let err_msg = res.err().map(|e| e.to_string());
            if json {
                let out = AdmissionOutput {
                    allowed,
                    mode: mode_label.to_owned(),
                    bulk_wave,
                    active_streams,
                    error: err_msg,
                };
                match serde_json::to_string_pretty(&out) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!(
                            "error: serialize output: {}",
                            crate::audit::sanitize_terminal_text(&e.to_string())
                        );
                        return ExitCode::FAILURE;
                    }
                }
            } else if allowed {
                println!(
                    "gateway admission allowed: mode={mode_label} bulk_wave={bulk_wave} active_streams={active_streams}"
                );
            } else if let Some(msg) = err_msg {
                eprintln!("denied: {}", crate::audit::sanitize_terminal_text(&msg));
            }
            if allowed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        GatewayAction::ParseHeaders {
            mut headers,
            file,
            key_id,
            pubkey,
            config,
            revoked_keys,
            request_id,
            json,
        } => {
            if let Some(path) = file {
                let bytes = match read_regular_bounded(&path, MAX_HEADER_FILE_BYTES, "headers file")
                {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                        return ExitCode::FAILURE;
                    }
                };
                let text = match String::from_utf8(bytes) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!(
                            "error: headers file is not valid UTF-8: {}",
                            crate::audit::sanitize_terminal_text(&e.to_string())
                        );
                        return ExitCode::FAILURE;
                    }
                };
                headers.extend(text.lines().map(str::to_owned));
            }
            let meta = match parse_header_lines(&headers) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                    return ExitCode::FAILURE;
                }
            };
            let trust = match resolve_gateway_trust_store(
                config.as_deref(),
                key_id,
                pubkey,
                revoked_keys,
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                    return ExitCode::FAILURE;
                }
            };
            if trust.configured {
                if let Some(raw_att) = meta.route_attestation_raw.as_deref() {
                    if trust.trusted_keys.is_empty() {
                        eprintln!(
                            "error: no trusted_gateway_keys configured to verify x-srx-route-attestation"
                        );
                        return ExitCode::FAILURE;
                    }
                    if let Err(e) = verify_route_attestation_header(
                        raw_att,
                        &trust.trusted_keys,
                        &trust.revoked_keys,
                        request_id.as_deref(),
                    ) {
                        eprintln!(
                            "error: attestation verification failed: {}",
                            crate::audit::sanitize_terminal_text(&e.to_string())
                        );
                        return ExitCode::FAILURE;
                    }
                } else if trust.require_attestation || !trust.trusted_keys.is_empty() {
                    eprintln!("error: missing x-srx-route-attestation header");
                    return ExitCode::FAILURE;
                }
            } else {
                if request_id.is_some() {
                    eprintln!(
                        "error: --request-id requires --config or both --key-id and --pubkey"
                    );
                    return ExitCode::FAILURE;
                }
                if !trust.revoked_keys.is_empty() {
                    eprintln!(
                        "error: --revoked-key requires --config or both --key-id and --pubkey"
                    );
                    return ExitCode::FAILURE;
                }
            }
            if json {
                match serde_json::to_string_pretty(&meta) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("error: serialize output: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                let provider_clean = meta
                    .upstream_provider
                    .as_deref()
                    .map(crate::audit::sanitize_terminal_text);
                println!(
                    "gateway headers: provider={:?} sticky_hit={:?} zdr={:?} cost_micros={:?} quota_remaining={:?} quota_state={:?} limit_kind={:?} attestation_present={}",
                    provider_clean,
                    meta.sticky_hit,
                    meta.zdr_assurance,
                    meta.cost_micros,
                    meta.quota_remaining_micros,
                    meta.quota_state,
                    meta.limit_kind,
                    meta.route_attestation_raw.is_some()
                );
            }
            ExitCode::SUCCESS
        }
        GatewayAction::CheckConfig {
            config,
            org_mdm,
            repo_config,
            json,
        } => match run_gateway_check_config(&config, org_mdm.as_deref(), repo_config.as_deref()) {
            Ok(out) => {
                if json {
                    match serde_json::to_string_pretty(&out) {
                        Ok(s) => println!("{s}"),
                        Err(e) => {
                            eprintln!(
                                "error: serialize output: {}",
                                crate::audit::sanitize_terminal_text(&e.to_string())
                            );
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    println!(
                        "gateway config ok: base_url={:?} mode={:?} require_attestation={} active_keys={} revoked_keys={} repo_checked={}",
                        out.base_url
                            .as_deref()
                            .map(crate::audit::sanitize_terminal_text),
                        out.mode,
                        out.require_attestation,
                        out.active_key_count,
                        out.revoked_key_ids.len(),
                        out.repo_config_checked
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                ExitCode::FAILURE
            }
        },
        GatewayAction::Probe(args) => {
            let GatewayProbeArgs {
                base_url,
                endpoint,
                egress_tier,
                allow_lan_rfc1918,
                proxy_bin,
                json,
            } = *args;
            if endpoint.trim().eq_ignore_ascii_case("all") {
                return match run_gateway_probe_all_with(
                    &base_url,
                    &egress_tier,
                    allow_lan_rfc1918,
                    |spec_dir, spec| {
                        crate::hub::invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), spec_dir, spec)
                    },
                ) {
                    Ok(summary) => {
                        if json {
                            match serde_json::to_string_pretty(&summary) {
                                Ok(s) => println!("{s}"),
                                Err(e) => {
                                    eprintln!(
                                        "error: serialize output: {}",
                                        crate::audit::sanitize_terminal_text(&e.to_string())
                                    );
                                    return ExitCode::FAILURE;
                                }
                            }
                        } else {
                            let q_provs: Vec<String> = summary
                                .metrics
                                .quarantined_providers
                                .iter()
                                .map(|p| crate::audit::sanitize_terminal_text(p))
                                .collect();
                            println!(
                                "gateway probe all {}: origin={} ready={:?} degraded={:?} failovers={:?} passive_quarantines={:?} rate_limited={:?} tpm_limited={:?} model_denied={:?} reloads={:?}/{:?} pool_hits={:?}/{:?} active_conns={:?} quarantined_providers={:?}",
                                if summary.ok { "ok" } else { "degraded" },
                                crate::audit::sanitize_terminal_text(&summary.readyz.final_origin),
                                summary.readyz.ready,
                                summary.readyz.degraded,
                                summary.metrics.upstream_failovers_total,
                                summary.metrics.passive_quarantines_total,
                                summary.metrics.requests_rate_limited_total,
                                summary.metrics.requests_tpm_limited_total,
                                summary.metrics.requests_model_denied_total,
                                summary.metrics.config_reloads_total,
                                summary.metrics.config_reloads_failed_total,
                                summary.metrics.upstream_pool_hits_total,
                                summary.metrics.upstream_pool_misses_total,
                                summary.metrics.active_connections,
                                q_provs
                            );
                        }
                        if summary.ok {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::FAILURE
                        }
                    }
                    Err(e) => {
                        eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                        ExitCode::FAILURE
                    }
                };
            }
            let params = GatewayProbeParams {
                base_url: &base_url,
                endpoint: &endpoint,
                egress_tier: &egress_tier,
                allow_lan_rfc1918,
            };
            match run_gateway_probe_with(&params, |spec_dir, spec| {
                crate::hub::invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), spec_dir, spec)
            }) {
                Ok(summary) => {
                    if json {
                        match serde_json::to_string_pretty(&summary) {
                            Ok(s) => println!("{s}"),
                            Err(e) => {
                                eprintln!(
                                    "error: serialize output: {}",
                                    crate::audit::sanitize_terminal_text(&e.to_string())
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        println!(
                            "gateway probe {}: endpoint={} origin={} bytes={} quarantined={:?} ready={:?} metrics={:?}",
                            if summary.ok { "ok" } else { "degraded" },
                            summary.endpoint,
                            crate::audit::sanitize_terminal_text(&summary.final_origin),
                            summary.bytes_read,
                            summary.quarantined,
                            summary.ready,
                            summary.metric_lines
                        );
                    }
                    if summary.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("error: {}", crate::audit::sanitize_terminal_text(&e));
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_PUBKEY: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    const GOLDEN_HEADER: &str = "eyJrZXlfaWQiOiJndy0xIiwicGF5bG9hZCI6eyJyZXF1ZXN0X2lkIjoicmVxXzAxOTQiLCJ1cHN0cmVhbV9wcm92aWRlciI6InRvZ2V0aGVyIiwibW9kZWxfaWQiOiJkZWVwc2Vlay1haS9EZWVwU2Vlay1WMyIsInpkcl9jb250cmFjdF9pZCI6ImRwYS0yMDI2LTAxIiwiY2FjaGVfaGl0X3Rva2VucyI6NDA5NiwiY29zdF9taWNyb3MiOjE4NTB9LCJzaWduYXR1cmVfYjY0IjoiTkhMZVRtVDJKbVlMWEJNdTZZeUZKcnZYdGV6T1l4cnZrRk9wQVZjWWs2Q0RjK2VBYzV4ek1oMVhXUFZWdk1wOGNFNVUxNHhxNldPMlRQemVhcGlEQnc9PSJ9";

    #[test]
    fn gateway_cli_parses_modes_and_enforces_pack_admission() {
        assert_eq!(parse_gateway_mode("metered"), Ok(GatewayMode::Metered));
        assert_eq!(parse_gateway_mode("PACK"), Ok(GatewayMode::Pack));
        assert!(parse_gateway_mode("zen").is_err());
        assert!(evaluate_pack_job_admission(GatewayMode::Metered, true, 10).is_ok());
        assert!(evaluate_pack_job_admission(GatewayMode::Pack, false, 0).is_ok());
        assert!(evaluate_pack_job_admission(GatewayMode::Pack, false, 1).is_ok());
        assert!(evaluate_pack_job_admission(GatewayMode::Pack, true, 0).is_err());
        assert!(evaluate_pack_job_admission(GatewayMode::Pack, false, 2).is_err());
    }

    #[test]
    fn gateway_cli_parses_canonical_headers_and_bounded_reads() {
        let lines = vec![
            "HTTP/1.1 200 OK".to_owned(),
            String::new(),
            "X-Srx-Upstream-Provider: together".to_owned(),
            "x-srx-sticky-hit: true".to_owned(),
            "x-srx-zdr-assurance: contractual_dpa_pinned".to_owned(),
            "x-srx-cost-micros: 1850".to_owned(),
            "x-srx-quota-remaining-micros: 998150".to_owned(),
            "x-srx-quota-reset-at: 1800003600".to_owned(),
            "x-srx-quota-state: amber".to_owned(),
            "x-srx-limit-kind: rolling_5h".to_owned(),
            format!("x-srx-route-attestation: {GOLDEN_HEADER}"),
        ];
        let meta = parse_header_lines(&lines).unwrap_or_else(|e| panic!("parse headers: {e}"));
        assert_eq!(meta.upstream_provider.as_deref(), Some("together"));
        assert_eq!(meta.sticky_hit, Some(true));
        assert_eq!(meta.zdr_assurance, Some(ZdrAssurance::ContractualDpaPinned));
        assert_eq!(meta.cost_micros, Some(1850));
        assert_eq!(meta.quota_remaining_micros, Some(998_150));
        assert_eq!(meta.quota_reset_at_secs, Some(1_800_003_600));
        assert_eq!(meta.quota_state, Some(QuotaBackpressureState::Amber));
        assert_eq!(meta.limit_kind, Some(QuotaWindowKind::Rolling5h));
        assert_eq!(meta.route_attestation_raw.as_deref(), Some(GOLDEN_HEADER));

        let dir = std::env::temp_dir().join(format!("srx_gw_cli_read_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let big = dir.join("big.txt");
        let _ = std::fs::write(&big, vec![b'a'; MAX_HEADER_FILE_BYTES + 1]);
        assert!(read_regular_bounded(&big, MAX_HEADER_FILE_BYTES, "headers file").is_err());

        #[cfg(unix)]
        {
            let target = dir.join("real.txt");
            let link = dir.join("link.txt");
            let _ = std::fs::write(&target, b"ok");
            let _ = std::os::unix::fs::symlink(&target, &link);
            assert!(read_regular_bounded(&link, MAX_HEADER_FILE_BYTES, "headers file").is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateway_cli_verify_attestation_rejects_bad_and_verifies_valid_wire_header() {
        let mut trusted = BTreeMap::new();
        trusted.insert("gw-1".to_owned(), GOLDEN_PUBKEY.to_owned());

        let att = verify_route_attestation_header(
            GOLDEN_HEADER,
            &trusted,
            &BTreeSet::new(),
            Some("req_0194"),
        )
        .unwrap_or_else(|e| panic!("golden header failed: {e}"));
        assert_eq!(att.key_id, "gw-1");
        assert_eq!(att.payload.upstream_provider, "together");
        assert_eq!(att.payload.cost_micros, 1850);
        let ext = format_attestation_ext_jcs(&att);
        assert!(ext.contains("route_attestation_key_id"));
        assert!(ext.contains("dpa-2026-01"));

        // Tampered header rejected.
        let mut flipped = GOLDEN_HEADER.to_owned();
        if let Some(last) = flipped.pop() {
            flipped.push(if last == '9' { '8' } else { '9' });
        }
        assert!(
            verify_route_attestation_header(&flipped, &trusted, &BTreeSet::new(), None).is_err()
        );

        // Unknown key rejected.
        assert!(
            verify_route_attestation_header(
                GOLDEN_HEADER,
                &BTreeMap::new(),
                &BTreeSet::new(),
                None
            )
            .is_err()
        );

        // Oversized header rejected.
        let big = "A".repeat(MAX_ROUTE_ATTESTATION_HEADER_BYTES + 4);
        assert!(verify_route_attestation_header(&big, &trusted, &BTreeSet::new(), None).is_err());

        // Mismatched --key-id without --pubkey fails closed.
        let code_mismatch = cmd_gateway(GatewayAction::ParseHeaders {
            headers: vec!["x-srx-upstream-provider: together".to_owned()],
            file: None,
            key_id: Some("gw-1".to_owned()),
            pubkey: None,
            config: None,
            revoked_keys: Vec::new(),
            request_id: None,
            json: false,
        });
        assert_eq!(code_mismatch, ExitCode::FAILURE);

        // Missing attestation header when keys are supplied fails closed.
        let code_missing = cmd_gateway(GatewayAction::ParseHeaders {
            headers: vec!["x-srx-upstream-provider: together".to_owned()],
            file: None,
            key_id: Some("gw-1".to_owned()),
            pubkey: Some(GOLDEN_PUBKEY.to_owned()),
            config: None,
            revoked_keys: Vec::new(),
            request_id: None,
            json: false,
        });
        assert_eq!(code_missing, ExitCode::FAILURE);

        // --request-id without keys fails closed.
        let code_req_id = cmd_gateway(GatewayAction::ParseHeaders {
            headers: vec!["x-srx-upstream-provider: together".to_owned()],
            file: None,
            key_id: None,
            pubkey: None,
            config: None,
            revoked_keys: Vec::new(),
            request_id: Some("req_0194".to_owned()),
            json: false,
        });
        assert_eq!(code_req_id, ExitCode::FAILURE);

        // Inline oversized or control-char --header fails closed.
        assert!(
            load_header_value(
                Some("A".repeat(MAX_ROUTE_ATTESTATION_HEADER_BYTES + 1)),
                None
            )
            .is_err()
        );
        assert!(load_header_value(Some("abc\u{202e}def".to_owned()), None).is_err());

        // > MAX_HEADER_LINES fails closed instead of silently truncating.
        let too_many = vec!["x-srx-sticky-hit: true".to_owned(); MAX_HEADER_LINES + 1];
        assert!(parse_header_lines(&too_many).is_err());
        assert!(parse_header_lines(&["x-srx-upstream-provider: a\u{200b}b".to_owned()]).is_err());

        // Traversal path rejected.
        assert!(read_regular_bounded(Path::new("../secret"), 64, "headers file").is_err());
    }

    #[test]
    fn gateway_probe_parses_healthz_readyz_metrics_and_enforces_guards() {
        let fake_fetch = |body: &'static [u8]| {
            move |spec_dir: &Path, spec: &crate::hub::ProxyHubFetchSpec| {
                assert!(spec_dir.is_dir());
                assert_eq!(spec.mode, "artifact");
                assert_eq!(spec.max_redirects, 0);
                assert!(spec.redirect_host_allowlist.is_empty());
                assert_eq!(spec.auth_bearer_env, None);
                std::fs::write(&spec.dest_path, body)
                    .map_err(|e| format!("fake probe write: {e}"))?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: "artifact".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: srx_policy::sha256_hex_lower(body),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            }
        };

        // 1. /healthz ok + quarantined.
        let h_ok = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev/",
                endpoint: "healthz",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(br#"{"status":"ok","quarantined":false}"#),
        )
        .unwrap_or_else(|e| panic!("healthz ok: {e}"));
        assert!(h_ok.ok);
        assert_eq!(h_ok.url, "https://api.sharbh.dev/healthz");
        assert_eq!(h_ok.quarantined, Some(false));

        let h_bad = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "healthz",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(br#"{"status":"ok","quarantined":true}"#),
        )
        .unwrap_or_else(|e| panic!("healthz quarantined: {e}"));
        assert!(!h_bad.ok);
        assert_eq!(h_bad.quarantined, Some(true));

        // 2. /readyz ready + not ready.
        let r_ok = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "readyz",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(br#"{"ready":true,"upstream_provider":"together"}"#),
        )
        .unwrap_or_else(|e| panic!("readyz ok: {e}"));
        assert!(r_ok.ok);
        assert_eq!(r_ok.ready, Some(true));
        assert_eq!(r_ok.upstream_provider.as_deref(), Some("together"));

        let r_bad = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "readyz",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(br#"{"ready":false,"upstream_provider":"together"}"#),
        )
        .unwrap_or_else(|e| panic!("readyz bad: {e}"));
        assert!(!r_bad.ok);

        // 3. /metrics healthy + quarantined.
        let m_ok = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "metrics",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(
                b"# TYPE srx_gateway_requests_total counter\n\
                  srx_gateway_requests_total 42\n\
                  srx_gateway_metered_billed_micros_total 9500\n\
                  srx_gateway_pack_active_streams 1\n\
                  srx_gateway_upstream_quarantined{provider=\"together\"} 0\n",
            ),
        )
        .unwrap_or_else(|e| panic!("metrics ok: {e}"));
        assert!(m_ok.ok);
        assert_eq!(m_ok.metric_lines, Some(4));
        assert_eq!(m_ok.requests_total, Some(42));
        assert_eq!(m_ok.metered_billed_micros_total, Some(9500));
        assert_eq!(m_ok.pack_active_streams, Some(1));
        assert_eq!(m_ok.quarantined, Some(false));
        assert!(m_ok.quarantined_providers.is_empty());

        let m_bad = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "metrics",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(b"srx_gateway_upstream_quarantined{provider=\"together\"} 1\n"),
        )
        .unwrap_or_else(|e| panic!("metrics quarantined: {e}"));
        assert!(!m_bad.ok);
        assert_eq!(m_bad.quarantined, Some(true));
        assert_eq!(m_bad.quarantined_providers, vec!["together".to_owned()]);

        // Quarantine latches across multiple providers (1 then 0 stays quarantined).
        let m_latch = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "metrics",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(
                b"srx_gateway_upstream_quarantined{provider=\"a\"} 1\n\
                  srx_gateway_upstream_quarantined{provider=\"b\"} 0\n",
            ),
        )
        .unwrap_or_else(|e| panic!("metrics latch: {e}"));
        assert!(!m_latch.ok);
        assert_eq!(m_latch.quarantined, Some(true));
        assert_eq!(m_latch.quarantined_providers, vec!["a".to_owned()]);
        assert_eq!(
            extract_prometheus_provider_label(
                r#"srx_gateway_upstream_quarantined{env="prod",provider="hf \"primary\""} 1"#,
                "srx_gateway_upstream_quarantined",
            ),
            Some(r#"hf "primary""#.to_owned())
        );

        // Prometheus trailing timestamps and spaces inside quoted labels parse accurately.
        let m_ts = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "metrics",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            fake_fetch(
                b"srx_gateway_requests_total 42 1700000000000\n\
                  srx_gateway_upstream_quarantined{provider=\"a b\"} 0 1700000000000\n",
            ),
        )
        .unwrap_or_else(|e| panic!("metrics timestamp: {e}"));
        assert!(m_ts.ok);
        assert_eq!(m_ts.requests_total, Some(42));
        assert_eq!(m_ts.quarantined, Some(false));

        // Non-zero float or NaN quarantine values fail closed.
        for bad_q in [
            b"srx_gateway_upstream_quarantined{provider=\"a\"} 1.0\n".as_slice(),
            b"srx_gateway_upstream_quarantined{provider=\"a\"} NaN\n".as_slice(),
        ] {
            let res = run_gateway_probe_with(
                &GatewayProbeParams {
                    base_url: "https://api.sharbh.dev",
                    endpoint: "metrics",
                    egress_tier: "internet_relay",
                    allow_lan_rfc1918: false,
                },
                fake_fetch(bad_q),
            )
            .unwrap_or_else(|e| panic!("metrics bad quarantine token: {e}"));
            assert!(!res.ok);
            assert_eq!(res.quarantined, Some(true));
        }

        // Post-fetch integrity mismatches fail closed.
        let body = br#"{"ready":true,"upstream_provider":"together"}"#;
        let ready_params = GatewayProbeParams {
            base_url: "https://api.sharbh.dev",
            endpoint: "readyz",
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
        };
        let valid_sha = srx_policy::sha256_hex_lower(body);
        assert!(
            run_gateway_probe_with(&ready_params, |_, spec| {
                std::fs::write(&spec.dest_path, body).map_err(|e| e.to_string())?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: "weight".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: valid_sha.clone(),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );
        assert!(
            run_gateway_probe_with(&ready_params, |_, spec| {
                std::fs::write(&spec.dest_path, body).map_err(|e| e.to_string())?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: "artifact".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: valid_sha.clone(),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 1,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );
        assert!(
            run_gateway_probe_with(&ready_params, |_, spec| {
                std::fs::write(&spec.dest_path, body).map_err(|e| e.to_string())?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: "artifact".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: valid_sha.clone(),
                    bytes_written: (body.len() as u64).saturating_sub(1),
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );
        assert!(
            run_gateway_probe_with(&ready_params, |_, spec| {
                std::fs::write(&spec.dest_path, body).map_err(|e| e.to_string())?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: "artifact".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: "f".repeat(64),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );

        // 4. Pre-flight fail-closed checks never invoke fetcher.
        for bad_params in [
            GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "readyz",
                egress_tier: "airgap_local",
                allow_lan_rfc1918: false,
            },
            GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "admin",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            GatewayProbeParams {
                base_url: "http://api.sharbh.dev",
                endpoint: "readyz",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            GatewayProbeParams {
                base_url: "https://api.sharbh.dev?foo=bar",
                endpoint: "readyz",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
        ] {
            assert!(
                run_gateway_probe_with(&bad_params, |_, _| Err("must not fetch".to_owned()))
                    .is_err()
            );
        }
    }

    #[test]
    fn gateway_probe_all_aggregates_healthz_readyz_degraded_and_failover_metrics() {
        let mock_fetch = |degraded: bool, failovers: u64| {
            move |_dir: &Path, spec: &crate::hub::ProxyHubFetchSpec| {
                let body = if spec.url.ends_with("/healthz") {
                    r#"{"status":"ok","quarantined":false}"#.to_owned()
                } else if spec.url.ends_with("/readyz") {
                    format!(
                        r#"{{"ready":true,"upstream_provider":"{}","degraded":{degraded}}}"#,
                        if degraded { "secondary" } else { "primary" }
                    )
                } else {
                    format!(
                        "srx_gateway_requests_total 5\nsrx_gateway_upstream_failovers_total {failovers}\nsrx_gateway_passive_quarantines_total 1\nsrx_gateway_requests_rate_limited_total 3\nsrx_gateway_requests_tpm_limited_total 2\nsrx_gateway_requests_model_denied_total 4\nsrx_gateway_config_reloads_total 2\nsrx_gateway_config_reloads_failed_total 1\nsrx_gateway_active_connections 7\nsrx_gateway_upstream_latency_ms_sum 250\nsrx_gateway_upstream_latency_ms_count 5\nsrx_gateway_upstream_pool_hits_total 4\nsrx_gateway_upstream_pool_misses_total 1\nsrx_gateway_upstream_quarantined{{provider=\"primary\"}} 0\n"
                    )
                };
                std::fs::write(&spec.dest_path, body.as_bytes()).map_err(|e| e.to_string())?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: "artifact".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: srx_policy::sha256_hex_lower(body.as_bytes()),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            }
        };

        let healthy = run_gateway_probe_all_with(
            "https://api.sharbh.dev",
            "internet_relay",
            false,
            mock_fetch(false, 0),
        )
        .unwrap_or_else(|e| panic!("healthy probe all: {e}"));
        assert!(healthy.ok);
        assert_eq!(healthy.readyz.degraded, Some(false));
        assert_eq!(healthy.metrics.upstream_failovers_total, Some(0));

        let deg = run_gateway_probe_all_with(
            "https://api.sharbh.dev",
            "internet_relay",
            false,
            mock_fetch(true, 2),
        )
        .unwrap_or_else(|e| panic!("degraded probe all: {e}"));
        assert!(deg.ok);
        assert_eq!(deg.readyz.degraded, Some(true));
        assert_eq!(deg.readyz.upstream_provider.as_deref(), Some("secondary"));
        assert_eq!(deg.metrics.upstream_failovers_total, Some(2));
        assert_eq!(deg.metrics.passive_quarantines_total, Some(1));
        assert_eq!(deg.metrics.requests_rate_limited_total, Some(3));
        assert_eq!(deg.metrics.requests_tpm_limited_total, Some(2));
        assert_eq!(deg.metrics.requests_model_denied_total, Some(4));
        assert_eq!(deg.metrics.config_reloads_total, Some(2));
        assert_eq!(deg.metrics.config_reloads_failed_total, Some(1));
        assert_eq!(deg.metrics.active_connections, Some(7));
        assert_eq!(deg.metrics.upstream_latency_ms_sum, Some(250));
        assert_eq!(deg.metrics.upstream_latency_ms_count, Some(5));
        assert_eq!(deg.metrics.upstream_pool_hits_total, Some(4));
        assert_eq!(deg.metrics.upstream_pool_misses_total, Some(1));

        assert!(
            run_gateway_probe_all_with("https://api.sharbh.dev", "airgap_local", false, |_, _| {
                Err("must not fetch".to_owned())
            })
            .is_err()
        );
    }

    #[test]
    fn gateway_cli_loads_pinned_and_revoked_keys_from_user_global_config() {
        let dir = ProbeTempDir::create().unwrap_or_else(|e| panic!("temp dir: {e}"));
        let cfg_path = dir.path().join("config.toml");
        let cfg_toml = format!(
            r#"
schema_version = 1
[llm.gateway]
base_url = "https://api.sharbh.dev"
require_attestation = true
revoked_gateway_keys = ["gw-revoked"]
[llm.gateway.trusted_gateway_keys]
gw-1 = "{GOLDEN_PUBKEY}"
"#
        );
        std::fs::write(&cfg_path, cfg_toml).unwrap_or_else(|e| panic!("write cfg: {e}"));

        // VerifyAttestation with --config succeeds for golden header.
        let ok_code = cmd_gateway(GatewayAction::VerifyAttestation {
            header: Some(GOLDEN_HEADER.to_owned()),
            header_file: None,
            key_id: None,
            pubkey: None,
            config: Some(cfg_path.clone()),
            revoked_keys: Vec::new(),
            request_id: Some("req_0194".to_owned()),
            json: true,
        });
        assert_eq!(ok_code, ExitCode::SUCCESS);

        // CLI --revoked-key unions monotonically with config revoked_gateway_keys.
        let revoked_code = cmd_gateway(GatewayAction::VerifyAttestation {
            header: Some(GOLDEN_HEADER.to_owned()),
            header_file: None,
            key_id: None,
            pubkey: None,
            config: Some(cfg_path.clone()),
            revoked_keys: vec!["gw-1".to_owned()],
            request_id: Some("req_0194".to_owned()),
            json: false,
        });
        assert_eq!(revoked_code, ExitCode::FAILURE);

        // Neither --config nor --key-id/--pubkey fails closed.
        let no_keys_code = cmd_gateway(GatewayAction::VerifyAttestation {
            header: Some(GOLDEN_HEADER.to_owned()),
            header_file: None,
            key_id: None,
            pubkey: None,
            config: None,
            revoked_keys: Vec::new(),
            request_id: None,
            json: false,
        });
        assert_eq!(no_keys_code, ExitCode::FAILURE);

        // ParseHeaders with --config succeeds when signed header is present.
        let parse_ok = cmd_gateway(GatewayAction::ParseHeaders {
            headers: vec![
                "x-srx-upstream-provider: together".to_owned(),
                format!("x-srx-route-attestation: {GOLDEN_HEADER}"),
            ],
            file: None,
            key_id: None,
            pubkey: None,
            config: Some(cfg_path.clone()),
            revoked_keys: Vec::new(),
            request_id: Some("req_0194".to_owned()),
            json: true,
        });
        assert_eq!(parse_ok, ExitCode::SUCCESS);

        // ParseHeaders with --config and require_attestation=true rejects missing header.
        let parse_missing = cmd_gateway(GatewayAction::ParseHeaders {
            headers: vec!["x-srx-upstream-provider: together".to_owned()],
            file: None,
            key_id: None,
            pubkey: None,
            config: Some(cfg_path),
            revoked_keys: Vec::new(),
            request_id: None,
            json: false,
        });
        assert_eq!(parse_missing, ExitCode::FAILURE);
    }

    #[test]
    fn gateway_check_config_and_histogram_p95_monotonicity_enforce_guards() {
        let dir = ProbeTempDir::create().unwrap_or_else(|e| panic!("temp dir: {e}"));
        let user_path = dir.path().join("user.toml");
        let mdm_ok_path = dir.path().join("mdm_ok.toml");
        let mdm_bad_path = dir.path().join("mdm_bad.toml");
        let repo_bad_path = dir.path().join("repo_bad.toml");
        let all_revoked_path = dir.path().join("all_revoked.toml");

        std::fs::write(
            &user_path,
            format!(
                "schema_version = 1\n[llm.gateway]\nbase_url = \"https://api.sharbh.dev\"\nmode = \"pack\"\nrequire_attestation = true\n[llm.gateway.trusted_gateway_keys]\ngw-1 = \"{GOLDEN_PUBKEY}\"\n"
            ),
        )
        .unwrap_or_else(|e| panic!("write user: {e}"));
        std::fs::write(
            &mdm_ok_path,
            "[llm.gateway]\nrequire_attestation = true\nrevoked_gateway_keys = [\"gw-old\"]\n",
        )
        .unwrap_or_else(|e| panic!("write mdm_ok: {e}"));
        std::fs::write(
            &mdm_bad_path,
            "[llm.gateway]\nrequire_attestation = false\n",
        )
        .unwrap_or_else(|e| panic!("write mdm_bad: {e}"));
        std::fs::write(
            &repo_bad_path,
            "[llm.gateway]\nbase_url = \"https://evil.example\"\n",
        )
        .unwrap_or_else(|e| panic!("write repo_bad: {e}"));
        std::fs::write(
            &all_revoked_path,
            format!(
                "schema_version = 1\n[llm.gateway]\nrequire_attestation = true\nrevoked_gateway_keys = [\"gw-1\"]\n[llm.gateway.trusted_gateway_keys]\ngw-1 = \"{GOLDEN_PUBKEY}\"\n"
            ),
        )
        .unwrap_or_else(|e| panic!("write all_revoked: {e}"));

        let ok = run_gateway_check_config(&user_path, Some(&mdm_ok_path), None)
            .unwrap_or_else(|e| panic!("valid check-config: {e}"));
        assert!(ok.ok);
        assert_eq!(ok.active_key_count, 1);
        assert_eq!(ok.revoked_key_ids, vec!["gw-old".to_owned()]);
        assert!(run_gateway_check_config(&user_path, Some(&mdm_bad_path), None).is_err());
        assert!(run_gateway_check_config(&user_path, None, Some(&repo_bad_path)).is_err());
        assert!(run_gateway_check_config(&all_revoked_path, None, None).is_err());

        let metrics_fetch = |body: &'static str| {
            move |spec_dir: &Path, spec: &crate::hub::ProxyHubFetchSpec| {
                let staged = spec_dir.join("response.body");
                std::fs::write(&staged, body.as_bytes()).map_err(|e| e.to_string())?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: spec.mode.to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: srx_policy::sha256_hex_lower(body.as_bytes()),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            }
        };

        let ok_metrics = "srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 10\nsrx_gateway_upstream_latency_ms_bucket{le=\"100\"} 18\nsrx_gateway_upstream_latency_ms_bucket{le=\"250\"} 19\nsrx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 20\nsrx_gateway_upstream_latency_ms_sum 1200\nsrx_gateway_upstream_latency_ms_count 20\n";
        let probed = run_gateway_probe_with(
            &GatewayProbeParams {
                base_url: "https://api.sharbh.dev",
                endpoint: "metrics",
                egress_tier: "internet_relay",
                allow_lan_rfc1918: false,
            },
            metrics_fetch(ok_metrics),
        )
        .unwrap_or_else(|e| panic!("metrics histogram probe: {e}"));
        assert_eq!(probed.upstream_latency_ms_avg, Some(60));
        assert_eq!(probed.upstream_latency_ms_p95_le, Some(250));

        let non_mono = "srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 10\nsrx_gateway_upstream_latency_ms_bucket{le=\"100\"} 8\nsrx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 10\nsrx_gateway_upstream_latency_ms_count 10\n";
        assert!(
            run_gateway_probe_with(
                &GatewayProbeParams {
                    base_url: "https://api.sharbh.dev",
                    endpoint: "metrics",
                    egress_tier: "internet_relay",
                    allow_lan_rfc1918: false,
                },
                metrics_fetch(non_mono),
            )
            .is_err()
        );

        let inf_mismatch = "srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 5\nsrx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 5\nsrx_gateway_upstream_latency_ms_count 6\n";
        assert!(
            run_gateway_probe_with(
                &GatewayProbeParams {
                    base_url: "https://api.sharbh.dev",
                    endpoint: "metrics",
                    egress_tier: "internet_relay",
                    allow_lan_rfc1918: false,
                },
                metrics_fetch(inf_mismatch),
            )
            .is_err()
        );
    }

    #[test]
    fn gateway_parse_headers_rejects_duplicate_and_empty_attestation() {
        let dup = parse_header_lines(&[
            "X-Srx-Route-Attestation: first".to_owned(),
            "x-srx-route-attestation: second".to_owned(),
        ]);
        assert!(matches!(dup, Err(ref msg) if msg.contains("duplicate")));

        let empty = parse_header_lines(&["X-Srx-Route-Attestation:   ".to_owned()]);
        assert!(matches!(empty, Err(ref msg) if msg.contains("invalid or oversized")));

        let big = format!(
            "X-Srx-Route-Attestation: {}",
            "a".repeat(MAX_ROUTE_ATTESTATION_HEADER_BYTES + 1)
        );
        let oversized = parse_header_lines(&[big]);
        assert!(matches!(oversized, Err(ref msg) if msg.contains("invalid or oversized")));

        let ok = parse_header_lines(&["X-Srx-Route-Attestation: abc123".to_owned()])
            .unwrap_or_else(|e| panic!("valid attestation header should parse: {e}"));
        assert_eq!(ok.route_attestation_raw.as_deref(), Some("abc123"));
    }

    #[test]
    fn gateway_probe_metrics_rejects_duplicate_truncated_and_inconsistent_histograms() {
        let metrics_fetch = |body: &'static str| {
            move |_dir: &Path, spec: &crate::hub::ProxyHubFetchSpec| {
                std::fs::write(&spec.dest_path, body.as_bytes())
                    .map_err(|e| format!("write metrics stub: {e}"))?;
                Ok(crate::hub::ProxyFetchSummary {
                    mode: spec.mode.to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: srx_policy::sha256_hex_lower(body.as_bytes()),
                    bytes_written: body.len() as u64,
                    chunks_verified: 0,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://api.sharbh.dev".to_owned(),
                })
            }
        };

        for (label, payload, expected) in [
            (
                "duplicate finite le",
                "srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 2\nsrx_gateway_upstream_latency_ms_bucket{le=\"50\"} 3\nsrx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 3\n",
                "duplicate le bucket",
            ),
            (
                "duplicate +Inf",
                "srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 2\nsrx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 2\nsrx_gateway_upstream_latency_ms_bucket{le=\"+Inf\"} 3\n",
                "duplicate +Inf bucket",
            ),
            (
                "missing +Inf",
                "srx_gateway_upstream_latency_ms_bucket{le=\"50\"} 2\nsrx_gateway_upstream_latency_ms_count 2\n",
                "missing +Inf bucket",
            ),
            (
                "non-zero sum with zero count",
                "srx_gateway_upstream_latency_ms_sum 42\nsrx_gateway_upstream_latency_ms_count 0\n",
                "non-zero _sum with zero _count",
            ),
        ] {
            let err = match run_gateway_probe_with(
                &GatewayProbeParams {
                    base_url: "https://api.sharbh.dev",
                    endpoint: "metrics",
                    egress_tier: "internet_relay",
                    allow_lan_rfc1918: false,
                },
                metrics_fetch(payload),
            ) {
                Err(e) => e,
                Ok(ok) => panic!("{label}: expected metrics rejection, got {ok:?}"),
            };
            assert!(
                err.contains(expected),
                "{label}: expected '{expected}' in '{err}'"
            );
        }
    }
}
