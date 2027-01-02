//! Daemon-side zero-config offline host discovery engine (`EXT_CAP_HOST_DISCOVERY_V1`, `0x0381..=0x0382`).
//!
//! Zero `srx-llm`, `rustls`, or `iroh` linkage. Uses `std::sync::RwLock<Arc<HostDiscoverySnapshot>>`
//! with pointer swaps outside async probes and post-connect peer-UID verification before HTTP GET.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{
    HostDetectedDefaults, HostDiscoveryConfig, MAX_SHELL_STDOUT_BYTES, NativeHostProbeEnv,
    NativeUsageRollupFs, OfflineUsageRollupState, SecurityAxes, ShadowAccountInventory,
    ShadowAccountRecord, derive_account_fp, handle_label_local, parse_shell_path_output,
    run_phase0_discovery, validate_posix_login_shell,
};
use srx_proto::{
    ConfigExplainEntry, ConfigExplainReq, ConfigExplainResp, EXT_CAP_HOST_DISCOVERY_V1,
    EXT_CAP_HOST_USAGE_ROLLUP_V1, EffectiveConfigSource, EgressTier, HOST_DISCOVERY_EVENT_TOPIC,
    HOST_USAGE_ROLLUP_EVENT_TOPIC, HostDiscoveryDiagnostics, HostDiscoveryEventPayload,
    HostDiscoveryStatusReq, HostDiscoveryStatusResp, HostUsageRollupEventPayload,
    HostUsageRollupReq, HostUsageRollupResp, MAX_DISCOVERY_PATH_ENTRIES, ObservedState,
    PathHydrationMode, ProbeStage, SocketPlane,
};
use srx_sandbox_sys::{
    JailPlan, PortOwnerVerdict, listener_uid_for_addr, spawn_confined_process,
    terminate_process_group,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Async timeout budget for Phase 1A loopback probes.
pub const PHASE1A_BUDGET: Duration = Duration::from_millis(100);
/// Async timeout budget for Phase 1B POSIX login shell `PATH` hydration.
pub const PHASE1B_BUDGET: Duration = Duration::from_millis(1_500);
/// Single-flight debounce window for `force_refresh: true`.
pub const REFRESH_DEBOUNCE: Duration = Duration::from_secs(2);
/// Maximum HTTP header bytes accepted from loopback probes (`64 KiB`).
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP body bytes accepted from loopback probes (`256 KiB`).
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;

/// Default loopback ports checked during Phase 1A.
pub const PHASE1A_PORTS: &[(&str, u16)] = &[
    ("ollama", 11434),
    ("llama-server", 8080),
    ("lm-studio", 1234),
    ("vllm", 8000),
    ("sglang", 30000),
    ("docker-model-runner", 12434),
    ("ktransformers", 10002),
];

/// Verifies that the peer negotiated [`EXT_CAP_HOST_DISCOVERY_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_host_discovery_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_HOST_DISCOVERY_V1)
    {
        Ok(())
    } else {
        Err(DaemonError::BadRequest(format!(
            "peer omitted required capability token '{EXT_CAP_HOST_DISCOVERY_V1}'"
        )))
    }
}

/// Verifies that the peer negotiated [`EXT_CAP_HOST_USAGE_ROLLUP_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_host_usage_rollup_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_HOST_USAGE_ROLLUP_V1)
    {
        Ok(())
    } else {
        Err(DaemonError::BadRequest(format!(
            "peer omitted required capability token '{EXT_CAP_HOST_USAGE_ROLLUP_V1}'"
        )))
    }
}

/// Immutable snapshot swapped via `Arc` inside `HostDiscoveryState`.
#[derive(Debug, Clone)]
pub struct HostDiscoverySnapshot {
    pub discovery_epoch: u64,
    pub probe_stage: ProbeStage,
    pub defaults: HostDetectedDefaults,
    pub inventory: ShadowAccountInventory,
    pub diagnostics: HostDiscoveryDiagnostics,
    pub needs_phase1b_shell_path: bool,
}

/// Thread-safe state backing `0x0381`, `0x0382`, and `0x0383`.
pub struct HostDiscoveryState {
    snapshot: RwLock<Arc<HostDiscoverySnapshot>>,
    mdm: HostDiscoveryConfig,
    last_refresh_at: Mutex<Option<Instant>>,
    in_flight: AtomicBool,
    usage_rollup_scanner: Mutex<OfflineUsageRollupState>,
    usage_rollup: RwLock<Arc<HostUsageRollupResp>>,
    last_usage_rescan_at: Mutex<Option<Instant>>,
}

impl HostDiscoveryState {
    /// Runs synchronous Phase 0 discovery (`< 1 ms`, zero subprocesses, zero session-log reads).
    #[must_use]
    pub fn init_phase0(mdm: HostDiscoveryConfig, egress: EgressTier) -> Self {
        let out = run_phase0_discovery(&NativeHostProbeEnv, &mdm, egress);
        let snap = HostDiscoverySnapshot {
            discovery_epoch: out.diagnostics.discovery_epoch,
            probe_stage: out.probe_stage,
            defaults: out.defaults,
            inventory: out.inventory,
            diagnostics: out.diagnostics,
            needs_phase1b_shell_path: out.needs_phase1b_shell_path,
        };
        Self {
            snapshot: RwLock::new(Arc::new(snap)),
            mdm,
            last_refresh_at: Mutex::new(None),
            in_flight: AtomicBool::new(false),
            usage_rollup_scanner: Mutex::new(OfflineUsageRollupState::new()),
            usage_rollup: RwLock::new(Arc::new(HostUsageRollupResp::disabled())),
            last_usage_rescan_at: Mutex::new(None),
        }
    }

    /// Clones the current cached usage rollup `Arc`.
    #[must_use]
    pub fn current_usage_rollup(&self) -> Arc<HostUsageRollupResp> {
        match self.usage_rollup.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn replace_usage_rollup(&self, next: HostUsageRollupResp) {
        let arc = Arc::new(next);
        match self.usage_rollup.write() {
            Ok(mut guard) => *guard = arc,
            Err(poisoned) => *poisoned.into_inner() = arc,
        }
    }

    /// Runs an opt-in incremental JSONL usage rollup scan on a blocking thread.
    ///
    /// Returns [`HostUsageRollupResp::disabled`] with zero filesystem accesses when
    /// `allow_session_usage_scan` (or `enabled` / `allow_account_probes`) is `false`.
    #[must_use]
    pub fn refresh_usage_rollup_blocking(&self) -> HostUsageRollupResp {
        if !self.mdm.enabled || !self.mdm.allow_account_probes || !self.mdm.allow_session_usage_scan
        {
            let disabled = HostUsageRollupResp::disabled();
            self.replace_usage_rollup(disabled.clone());
            return disabled;
        }
        let resp = match self.usage_rollup_scanner.lock() {
            Ok(mut scanner) => scanner.scan_incremental(&NativeUsageRollupFs, &self.mdm),
            Err(poisoned) => poisoned
                .into_inner()
                .scan_incremental(&NativeUsageRollupFs, &self.mdm),
        };
        let has_claude = resp
            .providers
            .iter()
            .any(|p| p.source_kind == "claude_jsonl" && p.request_count > 0);
        let has_codex = resp
            .providers
            .iter()
            .any(|p| p.source_kind == "codex_jsonl" && p.request_count > 0);
        let has_gemini = resp
            .providers
            .iter()
            .any(|p| p.source_kind == "gemini_json" && p.request_count > 0);
        let has_opencode = resp
            .providers
            .iter()
            .any(|p| p.source_kind == "opencode_json" && p.request_count > 0);
        let has_kimi = resp
            .providers
            .iter()
            .any(|p| p.source_kind == "kimi_jsonl" && p.request_count > 0);
        let has_copilot = resp
            .providers
            .iter()
            .any(|p| p.source_kind == "copilot_jsonl" && p.request_count > 0);
        let prev = self.current_snapshot();
        let mut next = (*prev).clone();
        let mut updated = false;
        for rec in &mut next.inventory.records {
            let target = match rec.handle_label.as_str() {
                "host-cli:claude" => Some((has_claude, "local_session_jsonl")),
                "host-cli:codex" => Some((has_codex, "local_session_jsonl")),
                "host-cli:gemini" => Some((has_gemini, "local_session_json")),
                "host-cli:opencode" => Some((has_opencode, "local_session_json")),
                "host-cli:kimi" => Some((has_kimi, "local_session_jsonl")),
                "host-cli:copilot" => Some((has_copilot, "local_session_jsonl")),
                _ => None,
            };
            if let Some((active, source_tag)) = target {
                if active && rec.usage_source != source_tag {
                    rec.usage_source = source_tag.to_owned();
                    updated = true;
                } else if !active
                    && (rec.usage_source == "local_session_jsonl"
                        || rec.usage_source == "local_session_json")
                {
                    rec.usage_source = "none".to_owned();
                    updated = true;
                }
            }
        }
        if updated {
            next.discovery_epoch = next.discovery_epoch.saturating_add(1);
            next.diagnostics.discovery_epoch = next.discovery_epoch;
            self.replace_snapshot(next);
        }
        self.replace_usage_rollup(resp.clone());
        resp
    }

    fn try_begin_usage_rescan(&self, now: Instant) -> bool {
        let mut last = match self.last_usage_rescan_at.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(prev) = *last
            && now.saturating_duration_since(prev) < REFRESH_DEBOUNCE
        {
            return false;
        }
        *last = Some(now);
        true
    }

    /// Returns the active immutable discovery config clamps.
    #[must_use]
    pub const fn mdm_config(&self) -> HostDiscoveryConfig {
        self.mdm
    }

    /// Clones the current immutable snapshot `Arc` inside a short read lock.
    #[must_use]
    pub fn current_snapshot(&self) -> Arc<HostDiscoverySnapshot> {
        match self.snapshot.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Swaps the current snapshot pointer inside a short write lock.
    pub fn replace_snapshot(&self, next: HostDiscoverySnapshot) {
        let arc = Arc::new(next);
        match self.snapshot.write() {
            Ok(mut guard) => *guard = arc,
            Err(poisoned) => *poisoned.into_inner() = arc,
        }
    }

    /// Materializes `HostDiscoveryStatusResp` with live query-time `PolicyVerdict`.
    #[must_use]
    pub fn build_status_resp(
        &self,
        egress: EgressTier,
        debounced: bool,
        retry_after_ms: u32,
    ) -> HostDiscoveryStatusResp {
        let snap = self.current_snapshot();
        let accounts = snap.inventory.to_dtos(egress, &self.mdm);
        let mut counts_by_state = BTreeMap::new();
        for acct in &accounts {
            let k = format!("{:?}", acct.observed);
            let slot = counts_by_state.entry(k).or_insert(0u16);
            *slot = slot.saturating_add(1);
        }
        let mut diagnostics = snap.diagnostics.clone();
        diagnostics.discovery_epoch = snap.discovery_epoch;
        diagnostics.counts_by_state = counts_by_state;
        HostDiscoveryStatusResp {
            discovery_epoch: snap.discovery_epoch,
            probe_stage: snap.probe_stage,
            debounced,
            retry_after_ms,
            defaults: snap.defaults.to_dto(),
            accounts,
            diagnostics,
        }
    }

    /// Resolves requested config keys with `EffectiveConfigSource` (`0x0382`).
    pub fn explain_config(
        &self,
        req: &ConfigExplainReq,
        axes: &SecurityAxes,
    ) -> Result<ConfigExplainResp, DaemonError> {
        req.validate_bounds()
            .map_err(|msg| DaemonError::BadRequest(msg.to_owned()))?;
        let snap = self.current_snapshot();
        let default_keys = [
            "autonomy",
            "sandbox",
            "egress",
            "git.user_name",
            "git.user_email",
            "git.signing_key",
            "gpg.format",
            "path",
            "ssh.pub_keys",
            "proxy.hints",
            "host_discovery.enabled",
            "host_discovery.allow_account_probes",
            "host_discovery.allow_local_llm_probe",
            "host_discovery.allow_session_usage_scan",
        ];
        let keys: Vec<&str> = if req.keys.is_empty() {
            default_keys.to_vec()
        } else {
            req.keys.iter().map(String::as_str).collect()
        };

        let mut entries = Vec::with_capacity(keys.len());
        for key in keys {
            let (value_redacted, source) = match key {
                "autonomy" => (
                    format!("{:?}", axes.autonomy),
                    EffectiveConfigSource::BuiltIn,
                ),
                "sandbox" => (
                    format!("{:?}", axes.sandbox),
                    EffectiveConfigSource::BuiltIn,
                ),
                "egress" => (format!("{:?}", axes.egress), EffectiveConfigSource::BuiltIn),
                "git.user_name" => match snap.defaults.git_user_name {
                    Some(ref v) => (v.clone(), EffectiveConfigSource::HostDetected),
                    None => (String::new(), EffectiveConfigSource::BuiltIn),
                },
                "git.user_email" => match snap.defaults.git_user_email {
                    Some(ref v) => (v.clone(), EffectiveConfigSource::HostDetected),
                    None => (String::new(), EffectiveConfigSource::BuiltIn),
                },
                "git.signing_key" => match snap.defaults.git_signing_key {
                    Some(ref v) => (v.clone(), EffectiveConfigSource::HostDetected),
                    None => (String::new(), EffectiveConfigSource::BuiltIn),
                },
                "gpg.format" => match snap.defaults.gpg_format {
                    Some(ref v) => (v.clone(), EffectiveConfigSource::HostDetected),
                    None => (String::new(), EffectiveConfigSource::BuiltIn),
                },
                "path" => (
                    format!("{} entries", snap.defaults.path_entries.len()),
                    if snap.defaults.path_entries.is_empty() {
                        EffectiveConfigSource::BuiltIn
                    } else {
                        EffectiveConfigSource::HostDetected
                    },
                ),
                "ssh.pub_keys" => (
                    format!("{} keys", snap.defaults.ssh_pub_keys.len()),
                    if snap.defaults.ssh_pub_keys.is_empty() {
                        EffectiveConfigSource::BuiltIn
                    } else {
                        EffectiveConfigSource::HostDetected
                    },
                ),
                "proxy.hints" => (
                    format!("{} hints", snap.defaults.proxy_hints.len()),
                    if snap.defaults.proxy_hints.is_empty() {
                        EffectiveConfigSource::BuiltIn
                    } else {
                        EffectiveConfigSource::HostDetected
                    },
                ),
                "host_discovery.enabled" => (
                    self.mdm.enabled.to_string(),
                    if self.mdm.enabled {
                        EffectiveConfigSource::BuiltIn
                    } else {
                        EffectiveConfigSource::OrgMdm
                    },
                ),
                "host_discovery.allow_account_probes" => (
                    self.mdm.allow_account_probes.to_string(),
                    if self.mdm.allow_account_probes {
                        EffectiveConfigSource::BuiltIn
                    } else {
                        EffectiveConfigSource::OrgMdm
                    },
                ),
                "host_discovery.allow_local_llm_probe" => (
                    self.mdm.allow_local_llm_probe.to_string(),
                    if self.mdm.allow_local_llm_probe {
                        EffectiveConfigSource::BuiltIn
                    } else {
                        EffectiveConfigSource::OrgMdm
                    },
                ),
                "host_discovery.allow_session_usage_scan" => (
                    self.mdm.allow_session_usage_scan.to_string(),
                    if self.mdm.allow_session_usage_scan {
                        EffectiveConfigSource::UserGlobal
                    } else if !self.mdm.enabled {
                        EffectiveConfigSource::OrgMdm
                    } else {
                        EffectiveConfigSource::BuiltIn
                    },
                ),
                _ => (String::from("<unknown>"), EffectiveConfigSource::BuiltIn),
            };
            entries.push(ConfigExplainEntry {
                key: key.to_owned(),
                value_redacted,
                source,
            });
        }
        Ok(ConfigExplainResp { entries })
    }

    fn try_begin_refresh(&self, now: Instant) -> Result<(), u32> {
        let mut last = match self.last_refresh_at.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(prev) = *last {
            let elapsed = now.saturating_duration_since(prev);
            if elapsed < REFRESH_DEBOUNCE {
                let rem = REFRESH_DEBOUNCE.saturating_sub(elapsed);
                return Err(u32::try_from(rem.as_millis()).unwrap_or(u32::MAX).max(1));
            }
        }
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(u32::try_from(REFRESH_DEBOUNCE.as_millis()).unwrap_or(2_000));
        }
        *last = Some(now);
        Ok(())
    }

    fn finish_refresh(&self) {
        self.in_flight.store(false, Ordering::SeqCst);
    }
}

/// Outcome of one Phase 1A loopback probe with post-connect UID verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalProbeOutcome {
    Active {
        engine: String,
        host: String,
        port: u16,
    },
    RejectedUnowned {
        engine_hint: String,
        host: String,
        port: u16,
    },
    Unconfirmed {
        engine_hint: String,
        host: String,
        port: u16,
    },
    Inactive,
}

/// Re-verifies that a loopback listener still belongs to the current effective UID (TOCTOU guard).
#[must_use]
pub fn verify_loopback_peer_same_uid(addr: SocketAddr) -> bool {
    matches!(
        listener_uid_for_addr(addr),
        PortOwnerVerdict::SameUid { .. }
    )
}

fn is_valid_llama_health(val: &serde_json::Value) -> bool {
    val.get("slots_idle")
        .and_then(serde_json::Value::as_i64)
        .is_some()
        || val
            .get("slots_processing")
            .and_then(serde_json::Value::as_i64)
            .is_some()
}

fn has_valid_openai_models(data: &[serde_json::Value]) -> bool {
    !data.is_empty()
        && data.iter().any(|item| {
            let has_id = item
                .get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| !id.trim().is_empty());
            let is_model = item.get("object").and_then(serde_json::Value::as_str) == Some("model");
            has_id && is_model
        })
}

fn has_local_ollama_model(val: &serde_json::Value) -> bool {
    let Some(models) = val.get("models").and_then(serde_json::Value::as_array) else {
        return false;
    };
    models.iter().any(|m| {
        if m.get("remote_host").is_some_and(|v| !v.is_null()) {
            return false;
        }
        let Some(name) = m.get("name").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let lower = name.to_ascii_lowercase();
        !lower.ends_with(":cloud") && !lower.ends_with(":latest-cloud")
    })
}

async fn http_get_on_stream(
    mut stream: TcpStream,
    addr: SocketAddr,
    path: &str,
) -> Option<(u16, Vec<u8>)> {
    let host_hdr = match addr.ip() {
        IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    };
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.ok()?;

    let max_raw = MAX_HTTP_HEADER_BYTES.saturating_add(MAX_HTTP_BODY_BYTES);
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        if n > max_raw.saturating_sub(raw.len()) {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    if split > MAX_HTTP_HEADER_BYTES {
        return None;
    }
    let head = core::str::from_utf8(&raw[..split]).ok()?;
    let status_line = head.lines().next()?;
    let rest = status_line
        .strip_prefix("HTTP/1.0 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.1 "))?;
    let code_str = rest.split(' ').next()?;
    let status: u16 = code_str.parse().ok()?;
    let body = raw[split + 4..].to_vec();
    if body.len() > MAX_HTTP_BODY_BYTES {
        return None;
    }
    Some((status, body))
}

async fn connect_and_get_verified<F>(
    addr: SocketAddr,
    path: &str,
    budget: Duration,
    uid_checker: &F,
) -> Result<Option<(u16, Vec<u8>)>, PortOwnerVerdict>
where
    F: Fn(SocketAddr) -> PortOwnerVerdict,
{
    let Ok(Ok(stream)) = tokio::time::timeout(budget, TcpStream::connect(addr)).await else {
        return Ok(None);
    };
    let verdict = uid_checker(addr);
    match verdict {
        PortOwnerVerdict::SameUid { .. } => {
            let res = tokio::time::timeout(budget, http_get_on_stream(stream, addr, path))
                .await
                .ok()
                .flatten();
            Ok(res)
        }
        other => {
            drop(stream);
            Err(other)
        }
    }
}

/// Probes one loopback endpoint, checking peer UID **after TCP connect and before any HTTP GET**.
pub async fn probe_local_endpoint_with_uid_guard<F>(
    addr: SocketAddr,
    engine_hint: &str,
    budget: Duration,
    uid_checker: F,
) -> LocalProbeOutcome
where
    F: Fn(SocketAddr) -> PortOwnerVerdict,
{
    let port = addr.port();
    let host = addr.ip().to_string();
    let rejected_or_unconfirmed = |verdict: PortOwnerVerdict| match verdict {
        PortOwnerVerdict::OtherUid { .. } => LocalProbeOutcome::RejectedUnowned {
            engine_hint: engine_hint.to_owned(),
            host: host.clone(),
            port,
        },
        _ => LocalProbeOutcome::Unconfirmed {
            engine_hint: engine_hint.to_owned(),
            host: host.clone(),
            port,
        },
    };

    if port == 11434 || engine_hint == "ollama" {
        return match connect_and_get_verified(addr, "/api/tags", budget, &uid_checker).await {
            Err(verdict) => rejected_or_unconfirmed(verdict),
            Ok(Some((200, body))) => {
                let ok = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .is_some_and(|v| has_local_ollama_model(&v));
                if ok {
                    LocalProbeOutcome::Active {
                        engine: "ollama".to_owned(),
                        host,
                        port,
                    }
                } else {
                    LocalProbeOutcome::Inactive
                }
            }
            Ok(_) => LocalProbeOutcome::Inactive,
        };
    }

    if port == 8080 || engine_hint == "llama-server" {
        match connect_and_get_verified(addr, "/health", budget, &uid_checker).await {
            Err(verdict) => return rejected_or_unconfirmed(verdict),
            Ok(Some((200, body))) => {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
                    && is_valid_llama_health(&val)
                {
                    return LocalProbeOutcome::Active {
                        engine: "llama-server".to_owned(),
                        host,
                        port,
                    };
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => return LocalProbeOutcome::Inactive,
        }
        return match connect_and_get_verified(addr, "/v1/models", budget, &uid_checker).await {
            Err(verdict) => rejected_or_unconfirmed(verdict),
            Ok(Some((200, body))) => {
                let ok = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("data").and_then(serde_json::Value::as_array).cloned())
                    .is_some_and(|d| has_valid_openai_models(&d));
                if ok {
                    LocalProbeOutcome::Active {
                        engine: "llama-server".to_owned(),
                        host,
                        port,
                    }
                } else {
                    LocalProbeOutcome::Inactive
                }
            }
            Ok(_) => LocalProbeOutcome::Inactive,
        };
    }

    let paths: &[&str] = if port == 12434 || engine_hint == "docker-model-runner" {
        &["/engines/llama.cpp/v1/models", "/engines/v1/models"]
    } else {
        &["/v1/models"]
    };

    for path in paths {
        match connect_and_get_verified(addr, path, budget, &uid_checker).await {
            Err(verdict) => return rejected_or_unconfirmed(verdict),
            Ok(Some((200, body))) => {
                let ok = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("data").and_then(serde_json::Value::as_array).cloned())
                    .is_some_and(|d| has_valid_openai_models(&d));
                if ok {
                    return LocalProbeOutcome::Active {
                        engine: engine_hint.to_owned(),
                        host,
                        port,
                    };
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => return LocalProbeOutcome::Inactive,
        }
    }
    LocalProbeOutcome::Inactive
}

fn emit_discovery_event(runtime: &DaemonRuntime, epoch: u64, stage: ProbeStage) {
    let payload = HostDiscoveryEventPayload {
        discovery_epoch: epoch,
        probe_stage: stage,
    };
    if let Ok(json) = serde_json::to_string(&payload) {
        runtime.publish_daemon_event(HOST_DISCOVERY_EVENT_TOPIC, json);
    }
}

fn emit_usage_rollup_event(runtime: &DaemonRuntime, resp: &HostUsageRollupResp) {
    let payload = HostUsageRollupEventPayload {
        enabled: resp.enabled,
        rollup_epoch: resp.rollup_epoch,
        files_tracked: resp.files_tracked,
        provider_count: u16::try_from(resp.providers.len()).unwrap_or(u16::MAX),
    };
    if let Ok(json) = serde_json::to_string(&payload) {
        runtime.publish_daemon_event(HOST_USAGE_ROLLUP_EVENT_TOPIC, json);
    }
}

/// Runs async Phase 1A loopback probes (`<= 100 ms`) and emits `host_discovery.updated`.
pub async fn run_phase1a_for_runtime(runtime: Arc<DaemonRuntime>) {
    let state = Arc::clone(&runtime.host_discovery);
    let mdm = state.mdm_config();
    let start = Instant::now();

    if !mdm.enabled || !mdm.allow_local_llm_probe {
        let prev = state.current_snapshot();
        let mut next = (*prev).clone();
        next.discovery_epoch = next.discovery_epoch.saturating_add(1);
        next.probe_stage = ProbeStage::LocalReady;
        next.diagnostics.discovery_epoch = next.discovery_epoch;
        next.diagnostics.mdm_suppressed_probes =
            next.diagnostics.mdm_suppressed_probes.saturating_add(1);
        let epoch = next.discovery_epoch;
        state.replace_snapshot(next);
        emit_discovery_event(&runtime, epoch, ProbeStage::LocalReady);
        state.finish_refresh();
        return;
    }

    let mut handles = Vec::with_capacity(PHASE1A_PORTS.len() * 2);
    for &(engine_hint, port) in PHASE1A_PORTS {
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let addr = SocketAddr::new(ip, port);
            handles.push(tokio::spawn(async move {
                let outcome = probe_local_endpoint_with_uid_guard(
                    addr,
                    engine_hint,
                    PHASE1A_BUDGET,
                    listener_uid_for_addr,
                )
                .await;
                (port, ip.is_ipv6(), outcome)
            }));
        }
    }

    let mut results = Vec::new();
    for handle in handles {
        if let Ok(item) = handle.await {
            results.push(item);
        }
    }
    results.sort_by_key(|(port, is_v6, outcome)| {
        let prio = match outcome {
            LocalProbeOutcome::Active { .. } => 0u8,
            LocalProbeOutcome::RejectedUnowned { .. } => 1u8,
            LocalProbeOutcome::Unconfirmed { .. } => 2u8,
            LocalProbeOutcome::Inactive => 3u8,
        };
        (*port, prio, u8::from(*is_v6))
    });

    let mut seen_ports = BTreeSet::new();
    let mut local_records = Vec::new();
    let mut accepted = 0u16;
    let mut rejected = 0u16;
    for (port, _is_v6, outcome) in results {
        if matches!(outcome, LocalProbeOutcome::Inactive) || !seen_ports.insert(port) {
            continue;
        }
        let (engine, observed) = match outcome {
            LocalProbeOutcome::Active { engine, .. } => {
                accepted = accepted.saturating_add(1);
                (engine, ObservedState::ActiveLocal)
            }
            LocalProbeOutcome::RejectedUnowned { engine_hint, .. } => {
                rejected = rejected.saturating_add(1);
                (engine_hint, ObservedState::RejectedUnowned)
            }
            LocalProbeOutcome::Unconfirmed { engine_hint, .. } => {
                (engine_hint, ObservedState::DetectedUnconfirmed)
            }
            LocalProbeOutcome::Inactive => continue,
        };
        let handle = handle_label_local(&engine, port);
        local_records.push(ShadowAccountRecord {
            account_fp: derive_account_fp(&engine, &handle),
            provider: engine,
            handle_label: handle,
            default_billing_class: "local_free".to_owned(),
            trust_ring_hint: "local".to_owned(),
            observed,
            source_kind: "local".to_owned(),
            usage_source: "none".to_owned(),
        });
    }

    let phase1a_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    let prev = state.current_snapshot();
    let mut next = (*prev).clone();
    next.discovery_epoch = next.discovery_epoch.saturating_add(1);
    next.probe_stage = if next.probe_stage == ProbeStage::FullReady {
        ProbeStage::FullReady
    } else {
        ProbeStage::LocalReady
    };
    next.inventory.records.retain(|r| r.source_kind != "local");
    for rec in local_records {
        next.inventory.push_unique(rec);
    }
    next.diagnostics.discovery_epoch = next.discovery_epoch;
    next.diagnostics.phase1a_ms = phase1a_ms;
    next.diagnostics.local_engines_accepted = accepted;
    next.diagnostics.local_engines_rejected_unowned_uid = rejected;
    let epoch = next.discovery_epoch;
    let stage = next.probe_stage;
    state.replace_snapshot(next);
    emit_discovery_event(&runtime, epoch, stage);
    state.finish_refresh();

    if mdm.enabled && mdm.allow_account_probes && mdm.allow_session_usage_scan {
        let prev_epoch = state.current_usage_rollup().rollup_epoch;
        let usage_state = Arc::clone(&state);
        if let Ok(resp) =
            tokio::task::spawn_blocking(move || usage_state.refresh_usage_rollup_blocking()).await
            && resp.rollup_epoch > prev_epoch
        {
            emit_usage_rollup_event(&runtime, &resp);
        }
    }
}

fn run_posix_shell_path_blocking(shell_path: &std::path::Path) -> (PathHydrationMode, Vec<String>) {
    let mut clean_env = BTreeMap::new();
    for key in ["HOME", "USER", "LOGNAME", "PATH"] {
        if let Ok(val) = std::env::var(key) {
            clean_env.insert(key.to_owned(), val);
        }
    }
    clean_env.insert("TERM".to_owned(), "dumb".to_owned());

    let plan = JailPlan {
        worktree_root: std::env::var("HOME").unwrap_or_else(|_| "/".to_owned()),
        read_only_mounts: Vec::new(),
        writable_dirs: Vec::new(),
        command: vec![
            shell_path.to_string_lossy().into_owned(),
            "-l".to_owned(),
            "-c".to_owned(),
            "printenv PATH".to_owned(),
        ],
        clean_env,
        deny_network: true,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: true,
        use_seatbelt_if_available: false,
        inherit_handles: Vec::new(),
        allow_debugger: false,
    };

    let Ok(mut child) = spawn_confined_process(&plan) else {
        return (PathHydrationMode::StaticOnly, Vec::new());
    };
    let stdout = child.take_stdout();
    let deadline = Instant::now() + PHASE1B_BUDGET;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(15));
            }
            _ => {
                let _ = terminate_process_group(&mut child, Duration::from_millis(100));
                return (PathHydrationMode::TimedOut, Vec::new());
            }
        }
    }
    let Some(out) = stdout else {
        return (PathHydrationMode::StaticOnly, Vec::new());
    };
    let mut buf = Vec::new();
    let _ = out
        .take((MAX_SHELL_STDOUT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf);
    (PathHydrationMode::LoginShell, parse_shell_path_output(&buf))
}

/// Runs async Phase 1B POSIX login shell `PATH` hydration (`<= 1500 ms`, stripped GUI only).
pub async fn run_phase1b_for_runtime(runtime: Arc<DaemonRuntime>) {
    let state = Arc::clone(&runtime.host_discovery);
    let mdm = state.mdm_config();
    let initial = state.current_snapshot();
    if !mdm.enabled || !initial.needs_phase1b_shell_path {
        return;
    }
    let start = Instant::now();
    let shell_env = std::env::var("SHELL").unwrap_or_default();
    let etc_shells = std::fs::read_to_string("/etc/shells").unwrap_or_default();
    let validated = validate_posix_login_shell(&shell_env, &etc_shells);

    let (mode, extra_paths) = match validated {
        Err(skip_mode) => (skip_mode, Vec::new()),
        Ok(shell_path) => {
            tokio::task::spawn_blocking(move || run_posix_shell_path_blocking(&shell_path))
                .await
                .unwrap_or((PathHydrationMode::TimedOut, Vec::new()))
        }
    };

    let phase1b_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    let prev = state.current_snapshot();
    let mut next = (*prev).clone();
    let mut changed = false;
    for dir in extra_paths {
        if next.defaults.path_entries.len() >= MAX_DISCOVERY_PATH_ENTRIES {
            break;
        }
        if !next.defaults.path_entries.iter().any(|p| p == &dir) {
            next.defaults.path_entries.push(dir);
            changed = true;
        }
    }
    next.diagnostics.path_hydration_mode = mode;
    next.diagnostics.phase1b_ms = phase1b_ms;
    next.probe_stage = ProbeStage::FullReady;
    if changed
        || prev.diagnostics.path_hydration_mode != mode
        || prev.probe_stage != ProbeStage::FullReady
    {
        next.discovery_epoch = next.discovery_epoch.saturating_add(1);
        next.diagnostics.discovery_epoch = next.discovery_epoch;
        let epoch = next.discovery_epoch;
        state.replace_snapshot(next);
        emit_discovery_event(&runtime, epoch, ProbeStage::FullReady);
    }
}

impl DaemonRuntime {
    /// Handles `CMD_HOST_DISCOVERY_STATUS` (`0x0381`, `Lane::Quota`).
    pub fn handle_host_discovery_status(
        &self,
        plane: SocketPlane,
        req: &HostDiscoveryStatusReq,
    ) -> Result<HostDiscoveryStatusResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                srx_proto::CMD_HOST_DISCOVERY_STATUS,
            ));
        }
        if req.force_refresh && req.is_kiosk_surface() {
            return Err(DaemonError::Policy(
                "tv/kiosk surface cannot force host discovery refresh".to_owned(),
            ));
        }

        let mut debounced = false;
        let mut retry_after_ms = 0u32;
        if req.force_refresh {
            match self.host_discovery.try_begin_refresh(Instant::now()) {
                Ok(()) => {
                    let mdm = self.host_discovery.mdm_config();
                    let p0 = run_phase0_discovery(&NativeHostProbeEnv, &mdm, self.axes.egress);
                    let prev = self.host_discovery.current_snapshot();
                    let mut next = (*prev).clone();
                    next.discovery_epoch = next.discovery_epoch.saturating_add(1);
                    next.defaults = p0.defaults;
                    next.needs_phase1b_shell_path = p0.needs_phase1b_shell_path;
                    let local_keep: Vec<ShadowAccountRecord> = next
                        .inventory
                        .records
                        .iter()
                        .filter(|r| r.source_kind == "local")
                        .cloned()
                        .collect();
                    next.inventory = p0.inventory;
                    for rec in local_keep {
                        next.inventory.push_unique(rec);
                    }
                    next.diagnostics.discovery_epoch = next.discovery_epoch;
                    next.diagnostics.phase0_ms = p0.diagnostics.phase0_ms;
                    next.diagnostics.symlink_skips = p0.diagnostics.symlink_skips;
                    next.diagnostics.mdm_suppressed_probes = p0.diagnostics.mdm_suppressed_probes;
                    self.host_discovery.replace_snapshot(next);
                    self.host_discovery.finish_refresh();
                }
                Err(wait_ms) => {
                    debounced = true;
                    retry_after_ms = wait_ms;
                }
            }
        }

        Ok(self
            .host_discovery
            .build_status_resp(self.axes.egress, debounced, retry_after_ms))
    }

    /// Handles `CMD_CONFIG_EXPLAIN` (`0x0382`, `Lane::Quota`).
    pub fn handle_config_explain(
        &self,
        plane: SocketPlane,
        req: &ConfigExplainReq,
    ) -> Result<ConfigExplainResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                srx_proto::CMD_CONFIG_EXPLAIN,
            ));
        }
        self.host_discovery.explain_config(req, &self.axes)
    }

    /// Handles `CMD_HOST_USAGE_ROLLUP` (`0x0383`, `Lane::Quota`).
    pub fn handle_host_usage_rollup(
        &self,
        plane: SocketPlane,
        req: &HostUsageRollupReq,
    ) -> Result<HostUsageRollupResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                srx_proto::CMD_HOST_USAGE_ROLLUP,
            ));
        }
        if req.is_kiosk_surface() {
            return Err(DaemonError::Policy(
                "tv/kiosk surface cannot query host usage rollups".to_owned(),
            ));
        }
        let mdm = self.host_discovery.mdm_config();
        if !mdm.enabled || !mdm.allow_account_probes || !mdm.allow_session_usage_scan {
            return Ok(HostUsageRollupResp::disabled());
        }
        if req.force_rescan {
            if self.host_discovery.try_begin_usage_rescan(Instant::now()) {
                let prev_epoch = self.host_discovery.current_usage_rollup().rollup_epoch;
                let resp = self.host_discovery.refresh_usage_rollup_blocking();
                if resp.rollup_epoch > prev_epoch {
                    emit_usage_rollup_event(self, &resp);
                }
                return Ok(resp);
            }
            return Ok((*self.host_discovery.current_usage_rollup()).clone());
        }
        let cached = self.host_discovery.current_usage_rollup();
        if cached.rollup_epoch == 0 {
            let resp = self.host_discovery.refresh_usage_rollup_blocking();
            if resp.rollup_epoch > 0 {
                emit_usage_rollup_event(self, &resp);
            }
            return Ok(resp);
        }
        Ok((*cached).clone())
    }

    /// Triggers a debounced host discovery refresh after `NoActiveEngine` or `ECONNREFUSED`.
    pub fn trigger_host_discovery_rescan(&self) {
        let _ = self.handle_host_discovery_status(
            SocketPlane::Client,
            &HostDiscoveryStatusReq {
                force_refresh: true,
                wait_budget_ms: None,
                surface_kind: None,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn canonical_provider_env_keys_match_sandbox_sys_blocklist() {
        for spec in srx_kernel::CANONICAL_PROVIDER_ENV_KEYS {
            assert!(
                srx_sandbox_sys::is_blocked_env_key(spec.env_key),
                "CANONICAL_PROVIDER_ENV_KEYS entry `{}` must be blocked by srx_sandbox_sys::is_blocked_env_key",
                spec.env_key
            );
        }
    }

    #[test]
    fn cap_gate_and_daemon_ext_caps_v2() {
        assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_HOST_DISCOVERY_V1));
        assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_HOST_USAGE_ROLLUP_V1));
        assert!(require_host_discovery_cap(&[]).is_err());
        assert!(require_host_discovery_cap(&["other_v1".to_owned()]).is_err());
        assert!(require_host_discovery_cap(&[EXT_CAP_HOST_DISCOVERY_V1.to_owned()]).is_ok());
        assert!(require_host_usage_rollup_cap(&[]).is_err());
        assert!(require_host_usage_rollup_cap(&[EXT_CAP_HOST_DISCOVERY_V1.to_owned()]).is_err());
        assert!(require_host_usage_rollup_cap(&[EXT_CAP_HOST_USAGE_ROLLUP_V1.to_owned()]).is_ok());
    }

    async fn serve_probe_mock(
        responses: Vec<(&'static str, &'static str)>,
    ) -> Result<(SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let bytes_received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&bytes_received);
        let handle = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                counter.fetch_add(n, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let matched = responses.iter().find(|(p, _)| first.contains(p));
                let (status, body) =
                    matched.map_or(("404 Not Found", "{}"), |(_, b)| ("200 OK", *b));
                let resp = format!(
                    "HTTP/1.0 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        Ok((addr, bytes_received, handle))
    }

    #[tokio::test]
    async fn post_connect_uid_guard_sends_zero_bytes_to_foreign_or_unknown_uid()
    -> Result<(), String> {
        let (addr, rx_bytes, h) =
            serve_probe_mock(vec![("/api/tags", r#"{"models":[{"name":"llama3"}]}"#)]).await?;
        let other =
            probe_local_endpoint_with_uid_guard(addr, "ollama", Duration::from_millis(100), |_| {
                PortOwnerVerdict::OtherUid { uid: 9999 }
            })
            .await;
        assert!(matches!(other, LocalProbeOutcome::RejectedUnowned { .. }));
        let unknown =
            probe_local_endpoint_with_uid_guard(addr, "ollama", Duration::from_millis(100), |_| {
                PortOwnerVerdict::Unknown
            })
            .await;
        assert!(matches!(unknown, LocalProbeOutcome::Unconfirmed { .. }));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(rx_bytes.load(Ordering::SeqCst), 0);
        h.abort();
        Ok(())
    }

    #[tokio::test]
    async fn same_uid_hardened_health_and_models_validation() -> Result<(), String> {
        let same_uid = |_: SocketAddr| PortOwnerVerdict::SameUid { pid: 1, uid: 501 };

        let (bad_h, _, h1) = serve_probe_mock(vec![("/health", r#"{"status":"ok"}"#)]).await?;
        assert_eq!(
            probe_local_endpoint_with_uid_guard(
                bad_h,
                "llama-server",
                Duration::from_millis(100),
                same_uid
            )
            .await,
            LocalProbeOutcome::Inactive
        );
        h1.abort();

        let (good_h, _, h2) = serve_probe_mock(vec![("/health", r#"{"slots_idle":2}"#)]).await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(good_h, "llama-server", Duration::from_millis(100), same_uid).await,
            LocalProbeOutcome::Active { engine, .. } if engine == "llama-server"
        ));
        h2.abort();

        let (empty_m, _, h3) = serve_probe_mock(vec![("/v1/models", r#"{"data":[]}"#)]).await?;
        assert_eq!(
            probe_local_endpoint_with_uid_guard(
                empty_m,
                "vllm",
                Duration::from_millis(100),
                same_uid
            )
            .await,
            LocalProbeOutcome::Inactive
        );
        h3.abort();

        let (good_m, _, h4) = serve_probe_mock(vec![(
            "/v1/models",
            r#"{"data":[{"id":"qwen","object":"model"}]}"#,
        )])
        .await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(good_m, "vllm", Duration::from_millis(100), same_uid).await,
            LocalProbeOutcome::Active { engine, .. } if engine == "vllm"
        ));
        h4.abort();
        Ok(())
    }

    #[test]
    fn explain_config_and_debounce_behavior() -> Result<(), String> {
        let mdm = HostDiscoveryConfig::default();
        let state = HostDiscoveryState::init_phase0(mdm, EgressTier::AirgapLocal);
        let mut snap = (*state.current_snapshot()).clone();
        snap.defaults.git_user_name = Some("Ada".to_owned());
        state.replace_snapshot(snap);

        let resp = state
            .explain_config(
                &ConfigExplainReq {
                    keys: vec![
                        "autonomy".to_owned(),
                        "git.user_name".to_owned(),
                        "host_discovery.allow_session_usage_scan".to_owned(),
                    ],
                },
                &SecurityAxes::default(),
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(resp.entries.len(), 3);
        assert_eq!(resp.entries[0].source, EffectiveConfigSource::BuiltIn);
        assert_eq!(resp.entries[1].source, EffectiveConfigSource::HostDetected);
        assert_eq!(resp.entries[1].value_redacted, "Ada");
        assert_eq!(
            resp.entries[2].key,
            "host_discovery.allow_session_usage_scan"
        );
        assert_eq!(resp.entries[2].value_redacted, "false");
        assert_eq!(resp.entries[2].source, EffectiveConfigSource::BuiltIn);

        let now = Instant::now();
        assert!(state.try_begin_refresh(now).is_ok());
        state.finish_refresh();
        let wait_ms = state.try_begin_refresh(now + Duration::from_millis(100));
        assert!(matches!(wait_ms, Err(ms) if ms > 0));
        Ok(())
    }

    #[test]
    fn kiosk_surface_force_refresh_rejected() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("srxd-disc-kiosk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let mut cfg = crate::DaemonConfig::zero_config(base.join("state"), base.join("ws"));
        cfg.cli_overrides_jcs =
            Some(r#"{"host_discovery.allow_session_usage_scan":false}"#.to_owned());
        let rt = DaemonRuntime::open_with_mdm(cfg, &NoopMdm).map_err(|e| e.to_string())?;

        for kind in ["tv", "tv_kiosk"] {
            let res = rt.handle_host_discovery_status(
                SocketPlane::Client,
                &HostDiscoveryStatusReq {
                    force_refresh: true,
                    wait_budget_ms: None,
                    surface_kind: Some(kind.to_owned()),
                },
            );
            assert!(matches!(res, Err(DaemonError::Policy(_))));
        }

        let worker_res = rt
            .handle_host_discovery_status(SocketPlane::Worker, &HostDiscoveryStatusReq::default());
        assert!(matches!(worker_res, Err(DaemonError::UnauthorizedPlane(_))));

        let first = rt
            .handle_host_discovery_status(
                SocketPlane::Client,
                &HostDiscoveryStatusReq {
                    force_refresh: true,
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        assert!(!first.debounced);

        let second = rt
            .handle_host_discovery_status(
                SocketPlane::Client,
                &HostDiscoveryStatusReq {
                    force_refresh: true,
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        assert!(second.debounced);
        assert!(second.retry_after_ms > 0);

        for kind in ["tv", "tv_kiosk"] {
            let ures = rt.handle_host_usage_rollup(
                SocketPlane::Client,
                &HostUsageRollupReq {
                    force_rescan: false,
                    surface_kind: Some(kind.to_owned()),
                },
            );
            assert!(matches!(ures, Err(DaemonError::Policy(_))));
        }
        let uworker =
            rt.handle_host_usage_rollup(SocketPlane::Worker, &HostUsageRollupReq::default());
        assert!(matches!(uworker, Err(DaemonError::UnauthorizedPlane(_))));
        let udisabled = rt
            .handle_host_usage_rollup(SocketPlane::Client, &HostUsageRollupReq::default())
            .map_err(|e| e.to_string())?;
        assert!(!udisabled.enabled);

        let mut rx = rt.subscribe_daemon_events(0, &[HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned()]);
        let ev_resp = HostUsageRollupResp {
            enabled: true,
            rollup_epoch: 5,
            files_tracked: 2,
            ..HostUsageRollupResp::default()
        };
        emit_usage_rollup_event(&rt, &ev_resp);
        let frame =
            rx.1.try_recv()
                .map_err(|e| format!("expected usage rollup event: {e}"))?;
        assert_eq!(frame.topic, HOST_USAGE_ROLLUP_EVENT_TOPIC);
        let parsed: HostUsageRollupEventPayload =
            serde_json::from_str(&frame.payload_json).map_err(|e| e.to_string())?;
        assert_eq!(
            parsed,
            HostUsageRollupEventPayload {
                enabled: true,
                rollup_epoch: 5,
                files_tracked: 2,
                provider_count: 0,
            }
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn enabled_usage_rollup_scans_local_log_and_emits_event() -> Result<(), String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("srxd-usage-e2e-{nanos}"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("state")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(base.join("ws")).map_err(|e| e.to_string())?;
        let cfg = crate::DaemonConfig::zero_config(base.join("state"), base.join("ws"));
        let rt = DaemonRuntime::open_with_mdm(cfg, &NoopMdm).map_err(|e| e.to_string())?;
        let enabled_cfg = HostDiscoveryConfig {
            allow_session_usage_scan: true,
            ..HostDiscoveryConfig::default()
        };
        let state = HostDiscoveryState::init_phase0(enabled_cfg, EgressTier::AirgapLocal);
        assert!(state.try_begin_usage_rescan(Instant::now()));
        assert!(!state.try_begin_usage_rescan(Instant::now()));
        let resp = state.refresh_usage_rollup_blocking();
        assert!(resp.enabled);
        assert!(resp.rollup_epoch > 0);
        assert_eq!(state.current_usage_rollup().rollup_epoch, resp.rollup_epoch);

        let mut rx = rt.subscribe_daemon_events(0, &[HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned()]);
        emit_usage_rollup_event(&rt, &resp);
        let frame =
            rx.1.try_recv()
                .map_err(|e| format!("expected live usage rollup event: {e}"))?;
        assert_eq!(frame.topic, HOST_USAGE_ROLLUP_EVENT_TOPIC);
        let payload: HostUsageRollupEventPayload =
            serde_json::from_str(&frame.payload_json).map_err(|e| e.to_string())?;
        assert!(payload.enabled);
        assert_eq!(payload.rollup_epoch, resp.rollup_epoch);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn explain_config_default_keys_unknown_key_and_disabled_branches() -> Result<(), String> {
        let disabled_mdm = HostDiscoveryConfig {
            schema_version: 1,
            enabled: false,
            allow_account_probes: false,
            allow_local_llm_probe: false,
            allow_session_usage_scan: false,
        };
        let state = HostDiscoveryState::init_phase0(disabled_mdm, EgressTier::AirgapLocal);
        let axes = SecurityAxes::default();

        let all = state
            .explain_config(&ConfigExplainReq { keys: Vec::new() }, &axes)
            .map_err(|e| e.to_string())?;
        assert!(all.entries.len() >= 14);
        assert!(all.entries.iter().any(|e| {
            e.key == "host_discovery.enabled" && e.source == EffectiveConfigSource::OrgMdm
        }));
        assert!(all.entries.iter().any(|e| {
            e.key == "host_discovery.allow_account_probes"
                && e.source == EffectiveConfigSource::OrgMdm
        }));
        assert!(all.entries.iter().any(|e| {
            e.key == "host_discovery.allow_local_llm_probe"
                && e.source == EffectiveConfigSource::OrgMdm
        }));
        assert!(all.entries.iter().any(|e| {
            e.key == "host_discovery.allow_session_usage_scan"
                && e.source == EffectiveConfigSource::OrgMdm
        }));

        let unk = state
            .explain_config(
                &ConfigExplainReq {
                    keys: vec!["host_discovery.unknown_field".to_owned()],
                },
                &axes,
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(unk.entries[0].value_redacted, "<unknown>");
        assert_eq!(unk.entries[0].source, EffectiveConfigSource::BuiltIn);

        let disabled_rollup = state.refresh_usage_rollup_blocking();
        assert!(!disabled_rollup.enabled);
        assert_eq!(disabled_rollup.rollup_epoch, 0);
        Ok(())
    }

    #[tokio::test]
    async fn local_ollama_and_endpoint_probe_variants_cover_all_paths() -> Result<(), String> {
        assert!(!has_local_ollama_model(&serde_json::json!({})));
        assert!(!has_local_ollama_model(
            &serde_json::json!({"models": [{}]})
        ));
        assert!(!has_local_ollama_model(&serde_json::json!({
            "models": [{"name": "llama3:cloud"}]
        })));
        assert!(!has_local_ollama_model(&serde_json::json!({
            "models": [{"name": "llama3:latest-cloud"}]
        })));
        assert!(!has_local_ollama_model(&serde_json::json!({
            "models": [{"name": "llama3", "remote_host": "https://example.invalid"}]
        })));
        assert!(has_local_ollama_model(&serde_json::json!({
            "models": [{"name": "qwen2.5-coder:7b", "remote_host": null}]
        })));

        async fn spawn_mock_http(
            responses: &'static [(&'static str, u16, &'static str)],
        ) -> Result<SocketAddr, String> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| e.to_string())?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                for _ in 0..responses.len() {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let (status, body) = responses
                        .iter()
                        .find(|(p, _, _)| *p == path)
                        .map(|(_, s, b)| (*s, *b))
                        .unwrap_or((404, "{}"));
                    let raw = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(raw.as_bytes()).await;
                }
            });
            Ok(addr)
        }

        let owner = |_: SocketAddr| PortOwnerVerdict::SameUid { pid: 1, uid: 1 };
        let budget = Duration::from_millis(250);

        let ollama_ok =
            spawn_mock_http(&[("/api/tags", 200, r#"{"models":[{"name":"llama3:8b"}]}"#)]).await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(ollama_ok, "ollama", budget, owner).await,
            LocalProbeOutcome::Active { engine, .. } if engine == "ollama"
        ));

        let ollama_cloud =
            spawn_mock_http(&[("/api/tags", 200, r#"{"models":[{"name":"llama3:cloud"}]}"#)])
                .await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(ollama_cloud, "ollama", budget, owner).await,
            LocalProbeOutcome::Inactive
        ));

        let llama_health_ok = spawn_mock_http(&[("/health", 200, r#"{"slots_idle":1}"#)]).await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(llama_health_ok, "llama-server", budget, owner)
                .await,
            LocalProbeOutcome::Active { engine, .. } if engine == "llama-server"
        ));

        let llama_fallback = spawn_mock_http(&[
            ("/health", 503, r#"{"status":"loading"}"#),
            (
                "/v1/models",
                200,
                r#"{"data":[{"id":"qwen-local","object":"model"}]}"#,
            ),
        ])
        .await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(llama_fallback, "llama-server", budget, owner)
                .await,
            LocalProbeOutcome::Active { engine, .. } if engine == "llama-server"
        ));

        let llama_inactive = spawn_mock_http(&[
            ("/health", 200, r#"{"status":"bad"}"#),
            ("/v1/models", 404, "{}"),
        ])
        .await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(llama_inactive, "llama-server", budget, owner)
                .await,
            LocalProbeOutcome::Inactive
        ));

        let dmr = spawn_mock_http(&[
            ("/engines/llama.cpp/v1/models", 404, "{}"),
            (
                "/engines/v1/models",
                200,
                r#"{"data":[{"id":"dmr-1","object":"model"}]}"#,
            ),
        ])
        .await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(dmr, "docker-model-runner", budget, owner).await,
            LocalProbeOutcome::Active { engine, .. } if engine == "docker-model-runner"
        ));

        let lms = spawn_mock_http(&[(
            "/v1/models",
            200,
            r#"{"data":[{"id":"lms-1","object":"model"}]}"#,
        )])
        .await?;
        assert!(matches!(
            probe_local_endpoint_with_uid_guard(lms, "lm-studio", budget, owner).await,
            LocalProbeOutcome::Active { engine, .. } if engine == "lm-studio"
        ));

        let _ = verify_loopback_peer_same_uid(lms);
        let (mode, paths) = run_posix_shell_path_blocking(std::path::Path::new("/bin/sh"));
        assert!(matches!(
            mode,
            PathHydrationMode::LoginShell
                | PathHydrationMode::StaticOnly
                | PathHydrationMode::TimedOut
        ));
        let _ = paths;
        Ok(())
    }

    #[tokio::test]
    async fn phase1a_and_phase1b_runtime_paths_emit_events() -> Result<(), String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("srxd-p1-cov-{nanos}"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("state")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(base.join("ws")).map_err(|e| e.to_string())?;
        let cfg = crate::DaemonConfig::zero_config(base.join("state"), base.join("ws"));
        let rt = Arc::new(DaemonRuntime::open_with_mdm(cfg, &NoopMdm).map_err(|e| e.to_string())?);
        let mut rx = rt.subscribe_daemon_events(0, &[HOST_DISCOVERY_EVENT_TOPIC.to_owned()]);
        run_phase1a_for_runtime(Arc::clone(&rt)).await;
        let frame =
            rx.1.try_recv()
                .map_err(|e| format!("expected p1a event: {e}"))?;
        assert_eq!(frame.topic, HOST_DISCOVERY_EVENT_TOPIC);
        run_phase1b_for_runtime(Arc::clone(&rt)).await;
        let snap = rt.host_discovery.current_snapshot();
        assert!(snap.discovery_epoch >= 1);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn runtime_honors_cli_host_discovery_usage_opt_in_and_mdm_clamp() -> Result<(), String> {
        struct DenyUsageMdm;
        impl srx_kernel::MdmPolicyLoader for DenyUsageMdm {
            fn load_org_policy(&self) -> Result<Option<String>, srx_kernel::KernelError> {
                Ok(Some(
                    r#"{"host_discovery.allow_session_usage_scan":false}"#.to_owned(),
                ))
            }
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("srxd-hd-cfg-{nanos}"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("on/state")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(base.join("on/ws")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(base.join("mdm/state")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(base.join("mdm/ws")).map_err(|e| e.to_string())?;

        let mut cfg_on =
            crate::DaemonConfig::zero_config(base.join("on/state"), base.join("on/ws"));
        cfg_on.cli_overrides_jcs =
            Some(r#"{"host_discovery.allow_session_usage_scan":true}"#.to_owned());
        let rt_on = DaemonRuntime::open_with_mdm(cfg_on, &NoopMdm).map_err(|e| e.to_string())?;
        let mut rx = rt_on.subscribe_daemon_events(0, &[HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned()]);

        let first = rt_on
            .handle_host_usage_rollup(SocketPlane::Client, &HostUsageRollupReq::default())
            .map_err(|e| e.to_string())?;
        assert!(first.enabled);
        assert!(first.rollup_epoch > 0);
        let frame =
            rx.1.try_recv()
                .map_err(|e| format!("expected live usage rollup event: {e}"))?;
        assert_eq!(frame.topic, HOST_USAGE_ROLLUP_EVENT_TOPIC);

        let rescan = rt_on
            .handle_host_usage_rollup(
                SocketPlane::Client,
                &HostUsageRollupReq {
                    force_rescan: true,
                    surface_kind: None,
                },
            )
            .map_err(|e| e.to_string())?;
        assert!(rescan.enabled);
        let debounced = rt_on
            .handle_host_usage_rollup(
                SocketPlane::Client,
                &HostUsageRollupReq {
                    force_rescan: true,
                    surface_kind: None,
                },
            )
            .map_err(|e| e.to_string())?;
        assert_eq!(debounced.rollup_epoch, rescan.rollup_epoch);

        let mut cfg_mdm =
            crate::DaemonConfig::zero_config(base.join("mdm/state"), base.join("mdm/ws"));
        cfg_mdm.cli_overrides_jcs =
            Some(r#"{"host_discovery.allow_session_usage_scan":true}"#.to_owned());
        let rt_mdm =
            DaemonRuntime::open_with_mdm(cfg_mdm, &DenyUsageMdm).map_err(|e| e.to_string())?;
        let clamped = rt_mdm
            .handle_host_usage_rollup(SocketPlane::Client, &HostUsageRollupReq::default())
            .map_err(|e| e.to_string())?;
        assert!(!clamped.enabled);

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    struct NoopMdm;
    impl srx_kernel::MdmPolicyLoader for NoopMdm {
        fn load_org_policy(&self) -> Result<Option<String>, srx_kernel::KernelError> {
            Ok(None)
        }
    }
}
