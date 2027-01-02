#![forbid(unsafe_code)]

//! `srxd` supervisor state machine for orthogonal BLE 5 proximity sessions (`ADR-0018`).
//!
//! Keeps `srxd` free of `proximity-ble`, `bao-tree`, `zbus`, `CoreBluetooth`, and `libdbus-sys`.

use serde::{Deserialize, Serialize};
use srx_kernel::{AuditCategory, AuditOutboxEntry, OutboxSeq};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, ProximityPosture, SandboxTier, SessionId,
    SurfaceKind, TrustRank,
};
use srx_sandbox_sys::{
    ChildProcessHandle, JailPlan, spawn_confined_process, terminate_process_group,
};
use srx_store::AuditStore;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Maximum queued payloads tracked on one active proximity session.
pub const PROXIMITY_MAX_QUEUED_PAYLOADS: usize = 1_024;
/// Maximum cumulative queued bytes tracked on one active proximity session (`16 MiB`).
pub const PROXIMITY_MAX_QUEUED_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum byte length allowed for proximity worker and state paths.
const MAX_PROXIMITY_PATH_BYTES: usize = 4_096;

fn is_invisible_format(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn validate_clean_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    let lossy = path.to_string_lossy();
    if lossy.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if lossy.trim_start().starts_with('-') {
        return Err(format!("{label} must not start with '-'"));
    }
    if lossy.len() > MAX_PROXIMITY_PATH_BYTES {
        return Err(format!(
            "{label} exceeds maximum path length ({MAX_PROXIMITY_PATH_BYTES} bytes)"
        ));
    }
    if lossy.chars().any(is_invisible_format) {
        return Err(format!("{label} contains control or invisible characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{label} must not contain parent traversal"));
    }
    if path.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg) if seg.to_str().is_some_and(is_windows_reserved_stem)
        )
    }) {
        return Err(format!("{label} uses a Windows reserved device name"));
    }
    Ok(())
}

fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_windows_reserved_stem(raw: &str) -> bool {
    let stem = raw
        .split('.')
        .next()
        .unwrap_or(raw)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_safe_change_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !is_windows_reserved_stem(id)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sanitize_audit_reason(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "disabled".to_owned()
    } else {
        cleaned
    }
}

/// Subdirectory inside `state_dir` holding the confined `srx-proximity` DTN spool.
pub const PROXIMITY_SPOOL_DIR_NAME: &str = "proximity-spool";

/// Builds a network-denied, zero-secret-env [`JailPlan`] for `srx-proximity`.
pub fn build_proximity_jail_plan(
    bin_path: &Path,
    state_dir: &Path,
    worker_sock: &Path,
    session_id: &str,
    ttl_secs: u64,
    adapter: &str,
) -> JailPlan {
    let mut read_only_mounts = Vec::new();
    if let Some(parent) = bin_path.parent()
        && !parent.as_os_str().is_empty()
    {
        read_only_mounts.push(parent.to_string_lossy().into_owned());
    }
    let state_str = state_dir.to_string_lossy().into_owned();
    JailPlan {
        worktree_root: state_str.clone(),
        read_only_mounts,
        writable_dirs: vec![state_str.clone()],
        command: vec![
            bin_path.to_string_lossy().into_owned(),
            "--ttl".to_owned(),
            ttl_secs.to_string(),
            "--adapter".to_owned(),
            adapter.to_owned(),
            "--worker-sock".to_owned(),
            worker_sock.to_string_lossy().into_owned(),
            "--session-id".to_owned(),
            session_id.to_owned(),
            "--spool-dir".to_owned(),
            state_dir
                .join(PROXIMITY_SPOOL_DIR_NAME)
                .to_string_lossy()
                .into_owned(),
        ],
        clean_env: BTreeMap::new(),
        deny_network: true,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: Some(state_str),
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: true,
        stdio_piped: false,
        use_seatbelt_if_available: cfg!(target_os = "macos"),
        inherit_handles: Vec::new(),
        allow_debugger: false,
    }
}

/// Required plain-English pre-session disclosure (`ADR-0018`).
pub const PROXIMITY_DISCLOSURE: &str = "OS 0x2A00 Device Name may expose host name during foreground BLE session. Stopping srx-proximity stops Sharbh listeners only, not OS Bluetooth controller power.";
/// Maximum permitted foreground session TTL (`24 h`).
pub const PROXIMITY_MAX_TTL_SECS: u64 = 86_400;
/// Default foreground session TTL (`4 h`).
pub const PROXIMITY_DEFAULT_TTL_SECS: u64 = 14_400;
/// Soft payload threshold requiring explicit `confirm_large = true` (`64 KiB`).
pub const PROXIMITY_SOFT_PAYLOAD_BYTES: u64 = 64 * 1024;
/// Hard proximity payload cap (`256 KiB`).
pub const PROXIMITY_HARD_PAYLOAD_BYTES: u64 = 256 * 1024;
/// CLI fallback hint emitted for payloads exceeding [`PROXIMITY_HARD_PAYLOAD_BYTES`].
pub const PROXIMITY_OVERSIZE_HINT: &str = "srx bundle export --change <id>";

/// Request payload for `CMD_PROXIMITY_ENABLE` (`0x0A09`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityEnableReq {
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Request payload for `CMD_PROXIMITY_DISABLE` (`0x0A0A`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityDisableReq {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request payload for `CMD_PROXIMITY_ENQUEUE` (`0x0A0C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityEnqueueReq {
    pub byte_len: u64,
    #[serde(default)]
    pub confirm_large: bool,
    #[serde(default)]
    pub change_id: Option<String>,
}

/// Request payload for `CMD_PROXIMITY_PAIR` (`0x0A0D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityPairReq {
    pub peer_short_fingerprint: String,
    #[serde(default)]
    pub foreground_manual: bool,
}

/// Response payload for `CMD_PROXIMITY_PAIR` (`0x0A0D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityPairResp {
    pub paired: bool,
    pub session_id: String,
    pub peer_short_fingerprint: String,
    pub remaining_ttl_secs: u64,
    pub foreground_manual_only: bool,
    pub disclosure: String,
}

/// Aggregated counter rollup posted by `srx-proximity` over `CMD_PROXIMITY_WORKER_SYNC` (`0x0A0E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityWorkerSyncReq {
    pub session_id: String,
    pub frames_sent: u64,
    pub frames_received: u64,
    pub bytes_synced: u64,
    pub leaves_verified: u64,
    pub peer_errors: u64,
    #[serde(default)]
    pub transport_mode: Option<String>,
    #[serde(default)]
    pub spool_queued: u32,
    #[serde(default)]
    pub spool_control: u32,
    #[serde(default)]
    pub spool_bulk: u32,
    #[serde(default)]
    pub spool_tombstones: u32,
}

/// Supervisor response returned to `srx-proximity` over `CMD_PROXIMITY_WORKER_SYNC` (`0x0A0E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityWorkerSyncResp {
    pub accepted: bool,
    pub remaining_ttl_secs: u64,
    pub should_stop: bool,
}

/// Resolves `srx-proximity` from validated `SRX_PROXIMITY_BIN` override or `srx_sys::resolve_helper_bin`.
pub fn resolve_proximity_worker_bin() -> Result<PathBuf, String> {
    if let Some(raw) = std::env::var_os("SRX_PROXIMITY_BIN").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(raw);
        if srx_sys::is_safe_helper_file(&candidate) {
            return Ok(candidate);
        }
        return Err(format!(
            "SRX_PROXIMITY_BIN '{}' is missing, a symlink, or not a safe executable",
            candidate.display()
        ));
    }
    srx_sys::resolve_helper_bin("srx-proximity").ok_or_else(|| {
        "srx-proximity worker binary not found; build with `cargo build -p srx-collab --features proximity-ble --bin srx-proximity`"
            .to_owned()
    })
}

/// Privacy-safe status DTO emitted by `srxd` (zero MAC addresses, tokens, or payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityStatusDto {
    pub active: bool,
    pub posture: ProximityPosture,
    pub session_id: Option<String>,
    pub remaining_ttl_secs: u64,
    pub queued_payloads: usize,
    pub queued_bytes: u64,
    #[serde(default)]
    pub transport_mode: Option<String>,
    #[serde(default)]
    pub spool_queued: u32,
    #[serde(default)]
    pub spool_control: u32,
    #[serde(default)]
    pub spool_bulk: u32,
    #[serde(default)]
    pub spool_tombstones: u32,
    pub badge: Option<String>,
    pub disclosure: String,
}

struct ActiveProximitySession {
    session_id: String,
    started_mono: Instant,
    started_wall_ns: i64,
    ttl_secs: u64,
    queued_payloads: usize,
    queued_bytes: u64,
    transport_mode: String,
    spool_queued: u32,
    spool_control: u32,
    spool_bulk: u32,
    spool_tombstones: u32,
    worker: Option<ChildProcessHandle>,
}

/// Permits `ProximitySync` for the operator only if the daemon's active policy set permits it.
fn check_policy(
    policy: &CedarPolicyEngine,
    egress_tier: EgressTier,
    now_wall_ns: i64,
) -> Result<(), String> {
    let ctx = PolicyContext {
        session_id: SessionId([0u8; 16]),
        autonomy_mode: AutonomyMode::PairXp,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: false,
        action_consumes_tainted_input: false,
        target_is_pinned_llm_provider: false,
        source_trust_rank: TrustRank::VerifiedArtifact,
        action_risk: ActionRisk::ExternalMutation,
        human_approved: true,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: false,
        room_shared: false,
        scrubbed_clean: true,
        surface_kind: SurfaceKind::Cli,
        peer_role: "operator".to_owned(),
        peer_verified: true,
        peer_revoked: false,
        target_url_scheme: None,
        target_url_host: None,
        target_url_path: None,
        expected_source_digest: None,
        declassification: None,
    };
    let decision = policy
        .evaluate_with_proximity_attrs(
            &PolicyRequest {
                principal_type: "User".to_owned(),
                principal_id: "operator".to_owned(),
                action: "ProximitySync".to_owned(),
                resource_type: "Repo".to_owned(),
                resource_id: "proximity-session".to_owned(),
                context: ctx,
            },
            ProximityPosture::PairedTeamDtn,
            now_wall_ns,
        )
        .map_err(|e| e.to_string())?;
    if !matches!(decision.verdict, PolicyVerdict::Permit) {
        return Err(format!(
            "proximity session denied by policy: {:?}",
            decision.verdict
        ));
    }
    Ok(())
}

/// Resident supervisor managing at most one foreground `srx-proximity` session (`0 MiB` when disabled).
#[derive(Default)]
pub struct ProximitySupervisor {
    active: Option<ActiveProximitySession>,
}

impl Drop for ProximitySupervisor {
    fn drop(&mut self) {
        if let Some(mut sess) = self.active.take()
            && let Some(ref mut handle) = sess.worker
        {
            let _ = terminate_process_group(handle, Duration::from_millis(250));
        }
    }
}

impl ProximitySupervisor {
    /// Creates a disabled proximity supervisor with zero spawned worker processes.
    pub fn new() -> Self {
        Self { active: None }
    }

    /// Enables a foreground `PairedTeamDtn` session if `policy`, the daemon's active set, permits it.
    pub fn enable(
        &mut self,
        policy: &CedarPolicyEngine,
        egress_tier: EgressTier,
        ttl_secs: u64,
        now_mono: Instant,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<ProximityStatusDto, String> {
        if ttl_secs == 0 || ttl_secs > PROXIMITY_MAX_TTL_SECS {
            return Err(format!(
                "proximity TTL {ttl_secs}s out of bounds (1..={PROXIMITY_MAX_TTL_SECS})"
            ));
        }
        if now_wall_ns <= 0 {
            return Err("proximity enable requires positive wall-clock timestamp".to_owned());
        }

        check_policy(policy, egress_tier, now_wall_ns)?;

        if self.active.is_some() {
            let _ = self.disable(now_wall_ns, "replaced", audit);
        }

        let session_id = Uuid::now_v7().to_string();
        self.active = Some(ActiveProximitySession {
            session_id: session_id.clone(),
            started_mono: now_mono,
            started_wall_ns: now_wall_ns,
            ttl_secs,
            queued_payloads: 0,
            queued_bytes: 0,
            transport_mode: "gatt".to_owned(),
            spool_queued: 0,
            spool_control: 0,
            spool_bulk: 0,
            spool_tombstones: 0,
            worker: None,
        });

        emit_rollup_audit(
            audit,
            "session_enabled",
            &session_id,
            ttl_secs,
            0,
            now_wall_ns,
        );
        Ok(self.status(now_mono, now_wall_ns))
    }

    /// Returns the OS PID of the currently supervised `srx-proximity` worker, if any.
    pub fn active_worker_pid(&self) -> Option<u32> {
        self.active
            .as_ref()
            .and_then(|sess| sess.worker.as_ref())
            .map(|handle| handle.pid)
    }

    /// Spawns a confined `srx-proximity` worker bound to the active foreground session.
    pub fn spawn_supervised_worker(
        &mut self,
        bin_path: &Path,
        state_dir: &Path,
        worker_sock: &Path,
        adapter: &str,
    ) -> Result<u32, String> {
        if !matches!(adapter, "mock" | "bluez" | "os-leaf") {
            return Err(format!("unsupported proximity adapter `{adapter}`"));
        }
        validate_clean_path(bin_path, "bin_path")?;
        validate_clean_path(state_dir, "state_dir")?;
        validate_clean_path(worker_sock, "worker_sock")?;
        let state_meta = fs::symlink_metadata(state_dir)
            .map_err(|e| format!("stat proximity state_dir: {e}"))?;
        if state_meta.file_type().is_symlink() || !state_meta.file_type().is_dir() {
            return Err("proximity state_dir must be a regular non-symlink directory".to_owned());
        }
        let spool_dir = state_dir.join(PROXIMITY_SPOOL_DIR_NAME);
        match fs::symlink_metadata(&spool_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(
                        "proximity spool dir must be a regular non-symlink directory".to_owned(),
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder
                    .create(&spool_dir)
                    .map_err(|err| format!("create proximity spool dir: {err}"))?;
                let meta = fs::symlink_metadata(&spool_dir)
                    .map_err(|err| format!("stat proximity spool dir: {err}"))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(
                        "proximity spool dir must be a regular non-symlink directory".to_owned(),
                    );
                }
            }
            Err(e) => return Err(format!("stat proximity spool dir: {e}")),
        }
        if !srx_sys::is_safe_helper_file(bin_path) {
            return Err(format!(
                "unsafe proximity worker binary path: {}",
                bin_path.display()
            ));
        }
        let Some(sess) = self.active.as_mut() else {
            return Err("proximity session is disabled".to_owned());
        };
        if let Some(ref mut old) = sess.worker.take() {
            let _ = terminate_process_group(old, Duration::from_millis(250));
        }
        let plan = build_proximity_jail_plan(
            bin_path,
            state_dir,
            worker_sock,
            &sess.session_id,
            sess.ttl_secs,
            adapter,
        );
        let handle = spawn_confined_process(&plan).map_err(|e| e.to_string())?;
        let pid = handle.pid;
        sess.worker = Some(handle);
        Ok(pid)
    }

    /// Stops any active worker process and resets the supervisor to `Disabled`.
    pub fn disable(
        &mut self,
        now_wall_ns: i64,
        reason: &str,
        audit: Option<&AuditStore>,
    ) -> ProximityStatusDto {
        if let Some(mut sess) = self.active.take() {
            if let Some(ref mut handle) = sess.worker {
                let _ = terminate_process_group(handle, Duration::from_millis(250));
            }
            emit_rollup_audit(
                audit,
                reason,
                &sess.session_id,
                sess.ttl_secs,
                sess.queued_bytes,
                now_wall_ns,
            );
        }
        ProximityStatusDto {
            active: false,
            posture: ProximityPosture::Disabled,
            session_id: None,
            remaining_ttl_secs: 0,
            queued_payloads: 0,
            queued_bytes: 0,
            transport_mode: None,
            spool_queued: 0,
            spool_control: 0,
            spool_bulk: 0,
            spool_tombstones: 0,
            badge: None,
            disclosure: PROXIMITY_DISCLOSURE.to_owned(),
        }
    }

    /// Immediately stops an active session when policy transitions to `AirgapLocal`.
    pub fn on_egress_tier_change(
        &mut self,
        new_tier: EgressTier,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> bool {
        if new_tier == EgressTier::AirgapLocal && self.active.is_some() {
            let _ = self.disable(now_wall_ns, "airgap_local_enforced", audit);
            return true;
        }
        false
    }

    /// Stops an active session that a changed policy set no longer permits.
    pub fn on_policy_change(
        &mut self,
        policy: &CedarPolicyEngine,
        egress_tier: EgressTier,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> bool {
        if self.active.is_some() && check_policy(policy, egress_tier, now_wall_ns).is_err() {
            let _ = self.disable(now_wall_ns, "policy_denied", audit);
            return true;
        }
        false
    }

    /// Stops the active session when either monotonic or wall-clock elapsed time exceeds TTL.
    pub fn poll_ttl(
        &mut self,
        now_mono: Instant,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> bool {
        let expired = self
            .active
            .as_ref()
            .is_some_and(|sess| remaining_ttl_secs(sess, now_mono, now_wall_ns) == 0);
        if expired {
            let _ = self.disable(now_wall_ns, "ttl_expired", audit);
            return true;
        }
        false
    }

    /// Validates payload size gates and records one queued payload counter on the active session.
    pub fn enqueue(
        &mut self,
        egress_tier: EgressTier,
        req: &ProximityEnqueueReq,
        now_mono: Instant,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<ProximityStatusDto, String> {
        let _ = self.on_egress_tier_change(egress_tier, now_wall_ns, audit);
        let _ = self.poll_ttl(now_mono, now_wall_ns, audit);
        let Some(sess) = self.active.as_mut() else {
            return Err("proximity session is disabled".to_owned());
        };
        if req.byte_len == 0 {
            return Err("payload byte_len must be > 0".to_owned());
        }
        if req.byte_len > PROXIMITY_HARD_PAYLOAD_BYTES {
            let change_id = req
                .change_id
                .as_deref()
                .filter(|id| is_safe_change_id(id))
                .unwrap_or("<id>");
            return Err(format!(
                "payload {} bytes exceeds 256 KiB limit; use `srx bundle export --change {change_id}`",
                req.byte_len
            ));
        }
        if let Some(id) = req.change_id.as_deref()
            && !is_safe_change_id(id)
        {
            return Err("invalid change_id".to_owned());
        }
        if req.byte_len > PROXIMITY_SOFT_PAYLOAD_BYTES && !req.confirm_large {
            return Err("payload exceeds 64 KiB; pass confirm_large=true (max 256 KiB)".to_owned());
        }
        if sess.queued_payloads >= PROXIMITY_MAX_QUEUED_PAYLOADS {
            return Err(format!(
                "proximity queue payload cap ({PROXIMITY_MAX_QUEUED_PAYLOADS}) reached"
            ));
        }
        let next_bytes = sess.queued_bytes.saturating_add(req.byte_len);
        if next_bytes > PROXIMITY_MAX_QUEUED_BYTES {
            return Err(format!(
                "proximity queue byte cap ({PROXIMITY_MAX_QUEUED_BYTES}) exceeded"
            ));
        }
        sess.queued_payloads = sess.queued_payloads.saturating_add(1);
        sess.queued_bytes = next_bytes;
        let session_id = sess.session_id.clone();
        let ttl_secs = sess.ttl_secs;
        let queued_bytes = sess.queued_bytes;
        emit_rollup_audit(
            audit,
            "payload_enqueued",
            &session_id,
            ttl_secs,
            queued_bytes,
            now_wall_ns,
        );
        Ok(self.status(now_mono, now_wall_ns))
    }

    /// Validates foreground manual peer pairing against the active session.
    pub fn pair(
        &mut self,
        egress_tier: EgressTier,
        req: &ProximityPairReq,
        now_mono: Instant,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<ProximityPairResp, String> {
        let _ = self.on_egress_tier_change(egress_tier, now_wall_ns, audit);
        let _ = self.poll_ttl(now_mono, now_wall_ns, audit);
        if !req.foreground_manual {
            return Err("proximity pairing requires foreground_manual=true".to_owned());
        }
        let fp = req.peer_short_fingerprint.as_str();
        if !(4..=64).contains(&fp.len())
            || !fp.as_bytes()[0].is_ascii_alphanumeric()
            || !fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid peer_short_fingerprint".to_owned());
        }
        let Some(sess) = self.active.as_ref() else {
            return Err("proximity session is disabled".to_owned());
        };
        let remaining_ttl_secs = remaining_ttl_secs(sess, now_mono, now_wall_ns);
        if remaining_ttl_secs == 0 {
            return Err("proximity session is disabled".to_owned());
        }
        let session_id = sess.session_id.clone();
        let ttl_secs = sess.ttl_secs;
        let queued_bytes = sess.queued_bytes;
        emit_rollup_audit(
            audit,
            "peer_paired",
            &session_id,
            ttl_secs,
            queued_bytes,
            now_wall_ns,
        );
        Ok(ProximityPairResp {
            paired: true,
            session_id,
            peer_short_fingerprint: fp.to_owned(),
            remaining_ttl_secs,
            foreground_manual_only: true,
            disclosure: PROXIMITY_DISCLOSURE.to_owned(),
        })
    }

    /// Records one aggregated worker sync rollup (`CMD_PROXIMITY_WORKER_SYNC`, `0x0A0E`).
    pub fn record_worker_sync(
        &mut self,
        egress_tier: EgressTier,
        req: &ProximityWorkerSyncReq,
        now_mono: Instant,
        now_wall_ns: i64,
        audit: Option<&AuditStore>,
    ) -> ProximityWorkerSyncResp {
        let _ = self.on_egress_tier_change(egress_tier, now_wall_ns, audit);
        let _ = self.poll_ttl(now_mono, now_wall_ns, audit);
        let Some(sess) = self.active.as_mut() else {
            return ProximityWorkerSyncResp {
                accepted: false,
                remaining_ttl_secs: 0,
                should_stop: true,
            };
        };
        if now_wall_ns <= 0 || !is_valid_session_id(&req.session_id) {
            return ProximityWorkerSyncResp {
                accepted: false,
                remaining_ttl_secs: 0,
                should_stop: true,
            };
        }
        if !ct_eq_bytes(sess.session_id.as_bytes(), req.session_id.as_bytes()) {
            return ProximityWorkerSyncResp {
                accepted: false,
                remaining_ttl_secs: 0,
                should_stop: true,
            };
        }
        let rem = remaining_ttl_secs(sess, now_mono, now_wall_ns);
        if rem == 0 {
            let _ = self.disable(now_wall_ns, "ttl_expired", audit);
            return ProximityWorkerSyncResp {
                accepted: false,
                remaining_ttl_secs: 0,
                should_stop: true,
            };
        }
        let next_transport = match req.transport_mode.as_deref() {
            Some("gatt") => Some("gatt"),
            Some("l2cap_coc") => Some("l2cap_coc"),
            None => None,
            Some(_) => {
                return ProximityWorkerSyncResp {
                    accepted: false,
                    remaining_ttl_secs: 0,
                    should_stop: true,
                };
            }
        };
        let Some(min_queued) = req.spool_control.checked_add(req.spool_bulk) else {
            return ProximityWorkerSyncResp {
                accepted: false,
                remaining_ttl_secs: 0,
                should_stop: true,
            };
        };
        if req.spool_queued < min_queued {
            return ProximityWorkerSyncResp {
                accepted: false,
                remaining_ttl_secs: 0,
                should_stop: true,
            };
        }
        if let Some(mode) = next_transport {
            sess.transport_mode = mode.to_owned();
        }
        sess.spool_control = req.spool_control;
        sess.spool_bulk = req.spool_bulk;
        sess.spool_queued = req.spool_queued;
        sess.spool_tombstones = req.spool_tombstones;
        let session_id = sess.session_id.clone();
        let ttl_secs = sess.ttl_secs;
        emit_rollup_audit(
            audit,
            "worker_sync_rollup",
            &session_id,
            ttl_secs,
            req.bytes_synced,
            now_wall_ns,
        );
        ProximityWorkerSyncResp {
            accepted: true,
            remaining_ttl_secs: rem,
            should_stop: false,
        }
    }

    /// Returns the privacy-safe status snapshot without emitting MAC addresses or payloads.
    pub fn status(&self, now_mono: Instant, now_wall_ns: i64) -> ProximityStatusDto {
        match self.active.as_ref() {
            Some(sess) => {
                let rem = remaining_ttl_secs(sess, now_mono, now_wall_ns);
                ProximityStatusDto {
                    active: rem > 0,
                    posture: if rem > 0 {
                        ProximityPosture::PairedTeamDtn
                    } else {
                        ProximityPosture::Disabled
                    },
                    session_id: (rem > 0).then(|| sess.session_id.clone()),
                    remaining_ttl_secs: rem,
                    queued_payloads: if rem > 0 { sess.queued_payloads } else { 0 },
                    queued_bytes: if rem > 0 { sess.queued_bytes } else { 0 },
                    transport_mode: (rem > 0).then(|| sess.transport_mode.clone()),
                    spool_queued: if rem > 0 { sess.spool_queued } else { 0 },
                    spool_control: if rem > 0 { sess.spool_control } else { 0 },
                    spool_bulk: if rem > 0 { sess.spool_bulk } else { 0 },
                    spool_tombstones: if rem > 0 { sess.spool_tombstones } else { 0 },
                    badge: (rem > 0).then(|| "BLE:ACTIVE".to_owned()),
                    disclosure: PROXIMITY_DISCLOSURE.to_owned(),
                }
            }
            None => ProximityStatusDto {
                active: false,
                posture: ProximityPosture::Disabled,
                session_id: None,
                remaining_ttl_secs: 0,
                queued_payloads: 0,
                queued_bytes: 0,
                transport_mode: None,
                spool_queued: 0,
                spool_control: 0,
                spool_bulk: 0,
                spool_tombstones: 0,
                badge: None,
                disclosure: PROXIMITY_DISCLOSURE.to_owned(),
            },
        }
    }
}

fn remaining_ttl_secs(sess: &ActiveProximitySession, now_mono: Instant, now_wall_ns: i64) -> u64 {
    if now_wall_ns <= 0 || sess.started_wall_ns <= 0 {
        return 0;
    }
    let mono_elapsed = now_mono
        .checked_duration_since(sess.started_mono)
        .unwrap_or(Duration::ZERO);
    if mono_elapsed >= Duration::from_secs(sess.ttl_secs) {
        return 0;
    }
    let wall_elapsed =
        now_wall_ns.saturating_sub(sess.started_wall_ns).max(0) as u64 / 1_000_000_000;
    let elapsed = mono_elapsed.as_secs().max(wall_elapsed);
    sess.ttl_secs.saturating_sub(elapsed)
}

fn emit_rollup_audit(
    audit: Option<&AuditStore>,
    event: &str,
    session_id: &str,
    ttl_secs: u64,
    bytes_synced: u64,
    now_wall_ns: i64,
) {
    let Some(store) = audit else {
        return;
    };
    let safe_event = sanitize_audit_reason(event);
    let val = serde_json::json!({
        "event": safe_event,
        "session_id": session_id,
        "ttl_secs": ttl_secs,
        "bytes_synced": bytes_synced,
    });
    let payload = srx_kernel::to_jcs(&val).unwrap_or_else(|_| val.to_string());
    let entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(0),
        event_id: Uuid::now_v7(),
        category: AuditCategory::ProximityDtn,
        actor: "srxd".to_owned(),
        payload_jcs: payload,
        created_ns: now_wall_ns,
    };
    let _ = store.append_event_with_ext(&entry, "{}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kernel::BreakerConfig;

    #[test]
    fn supervisor_enforces_airgap_ttl_wakeup_and_audit_rollup()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srxd-prox-unit-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir)?;
        let audit = AuditStore::open(&dir.join("srx-audit.db"), BreakerConfig::default())?;

        let mut sup = ProximitySupervisor::new();
        let baseline = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
        let start = Instant::now();
        let wall0 = 1_000_000_000_000i64;

        // AirgapLocal fails closed via inv-13d.
        assert!(
            sup.enable(
                &baseline,
                EgressTier::AirgapLocal,
                60,
                start,
                wall0,
                Some(&audit)
            )
            .is_err()
        );
        assert!(
            sup.enable(
                &baseline,
                EgressTier::LanVpnMesh,
                86_401,
                start,
                wall0,
                Some(&audit)
            )
            .is_err()
        );

        let active = sup.enable(
            &baseline,
            EgressTier::LanVpnMesh,
            60,
            start,
            wall0,
            Some(&audit),
        )?;
        assert!(active.active);
        assert_eq!(active.badge.as_deref(), Some("BLE:ACTIVE"));
        assert!(active.disclosure.contains("0x2A00"));

        // Switching to AirgapLocal stops active session immediately.
        assert!(sup.on_egress_tier_change(EgressTier::AirgapLocal, wall0 + 1_000, Some(&audit)));
        assert!(!sup.status(start, wall0 + 1_000).active);

        // Wall-clock jump past TTL stops session (host suspend/wake guard).
        let _ = sup.enable(
            &baseline,
            EgressTier::InternetRelay,
            60,
            start,
            wall0,
            Some(&audit),
        )?;
        assert!(sup.poll_ttl(
            start + Duration::from_secs(2),
            wall0 + 61_000_000_000,
            Some(&audit)
        ));
        assert!(
            !sup.status(start + Duration::from_secs(2), wall0 + 61_000_000_000)
                .active
        );

        let rows = audit.recent_events(20, Some(AuditCategory::ProximityDtn))?;
        assert!(rows.len() >= 4);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn adr0034_proximity_guard_rejects_tag_chars_and_fillers() {
        for ch in [
            '\u{E0001}',
            '\u{E007F}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{202E}',
            '\x07',
        ] {
            assert!(
                is_invisible_format(ch),
                "proximity guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_format('a'));
    }

    #[test]
    fn proximity_rejects_leading_dash_change_id_and_peer_fingerprint() -> Result<(), String> {
        let mut sup = ProximitySupervisor::new();
        let baseline = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
        let now_mono = Instant::now();
        let now_wall = 1_700_000_000_000_000_000i64;
        let _ = sup.enable(
            &baseline,
            EgressTier::LanVpnMesh,
            600,
            now_mono,
            now_wall,
            None,
        )?;

        let err = sup
            .enqueue(
                EgressTier::LanVpnMesh,
                &ProximityEnqueueReq {
                    byte_len: PROXIMITY_HARD_PAYLOAD_BYTES + 1,
                    confirm_large: true,
                    change_id: Some("-rf".to_owned()),
                },
                now_mono,
                now_wall,
                None,
            )
            .err()
            .unwrap_or_default();
        assert!(
            err.contains("srx bundle export --change <id>"),
            "unexpected oversize hint: {err}"
        );

        for bad_fp in ["-abcd", "----"] {
            assert_eq!(
                sup.pair(
                    EgressTier::LanVpnMesh,
                    &ProximityPairReq {
                        peer_short_fingerprint: bad_fp.to_owned(),
                        foreground_manual: true,
                    },
                    now_mono,
                    now_wall,
                    None,
                )
                .err()
                .as_deref(),
                Some("invalid peer_short_fingerprint")
            );
        }
        Ok(())
    }

    #[test]
    fn record_worker_sync_rejects_u32_spool_counter_overflow_without_mutating_session()
    -> Result<(), String> {
        let mut sup = ProximitySupervisor::new();
        let baseline = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
        let now_mono = Instant::now();
        let now_wall = 1_700_000_000_000_000_000i64;
        let enabled = sup.enable(
            &baseline,
            EgressTier::LanVpnMesh,
            600,
            now_mono,
            now_wall,
            None,
        )?;
        let session_id = enabled
            .session_id
            .ok_or_else(|| "missing session_id".to_owned())?;

        let ok_resp = sup.record_worker_sync(
            EgressTier::LanVpnMesh,
            &ProximityWorkerSyncReq {
                session_id: session_id.clone(),
                frames_sent: 1,
                frames_received: 1,
                bytes_synced: 512,
                leaves_verified: 1,
                peer_errors: 0,
                transport_mode: Some("gatt".to_owned()),
                spool_queued: 3,
                spool_control: 1,
                spool_bulk: 2,
                spool_tombstones: 4,
            },
            now_mono,
            now_wall,
            None,
        );
        assert!(ok_resp.accepted);
        assert!(!ok_resp.should_stop);

        let bad_resp = sup.record_worker_sync(
            EgressTier::LanVpnMesh,
            &ProximityWorkerSyncReq {
                session_id,
                frames_sent: 2,
                frames_received: 2,
                bytes_synced: 1024,
                leaves_verified: 2,
                peer_errors: 0,
                transport_mode: Some("l2cap_coc".to_owned()),
                spool_queued: u32::MAX,
                spool_control: u32::MAX,
                spool_bulk: 1,
                spool_tombstones: 9,
            },
            now_mono,
            now_wall,
            None,
        );
        assert!(!bad_resp.accepted);
        assert!(bad_resp.should_stop);

        let st = sup.status(now_mono, now_wall);
        assert_eq!(st.transport_mode.as_deref(), Some("gatt"));
        assert_eq!(st.spool_queued, 3);
        assert_eq!(st.spool_control, 1);
        assert_eq!(st.spool_bulk, 2);
        assert_eq!(st.spool_tombstones, 4);
        Ok(())
    }

    #[test]
    fn enqueue_rejects_unsafe_and_reserved_change_id_on_normal_payloads() -> Result<(), String> {
        let mut sup = ProximitySupervisor::new();
        let baseline = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
        let now_mono = Instant::now();
        let now_wall = 1_700_000_000_000_000_000i64;
        let _ = sup.enable(
            &baseline,
            EgressTier::LanVpnMesh,
            600,
            now_mono,
            now_wall,
            None,
        )?;

        for bad in ["../etc", "-rf", "CON", "bad\x1b[31m"] {
            assert_eq!(
                sup.enqueue(
                    EgressTier::LanVpnMesh,
                    &ProximityEnqueueReq {
                        byte_len: 128,
                        confirm_large: false,
                        change_id: Some(bad.to_owned()),
                    },
                    now_mono,
                    now_wall,
                    None,
                )
                .err()
                .as_deref(),
                Some("invalid change_id"),
                "expected rejection for change_id={bad:?}"
            );
        }
        let st_after_reject = sup.status(now_mono, now_wall);
        assert_eq!(st_after_reject.queued_payloads, 0);
        assert_eq!(st_after_reject.queued_bytes, 0);

        let ok_st = sup.enqueue(
            EgressTier::LanVpnMesh,
            &ProximityEnqueueReq {
                byte_len: 128,
                confirm_large: false,
                change_id: Some("chg-01_ok".to_owned()),
            },
            now_mono,
            now_wall,
            None,
        )?;
        assert_eq!(ok_st.queued_payloads, 1);
        assert_eq!(ok_st.queued_bytes, 128);
        Ok(())
    }

    #[test]
    fn record_worker_sync_rejects_underreported_spool_queued_and_expired_status_clears_metadata()
    -> Result<(), String> {
        let mut sup = ProximitySupervisor::new();
        let baseline = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
        let now_mono = Instant::now();
        let now_wall = 1_700_000_000_000_000_000i64;
        let enabled = sup.enable(
            &baseline,
            EgressTier::LanVpnMesh,
            60,
            now_mono,
            now_wall,
            None,
        )?;
        let session_id = enabled
            .session_id
            .ok_or_else(|| "missing session_id".to_owned())?;
        let _ = sup.enqueue(
            EgressTier::LanVpnMesh,
            &ProximityEnqueueReq {
                byte_len: 256,
                confirm_large: false,
                change_id: Some("chg-spool".to_owned()),
            },
            now_mono,
            now_wall,
            None,
        )?;

        let ok_resp = sup.record_worker_sync(
            EgressTier::LanVpnMesh,
            &ProximityWorkerSyncReq {
                session_id: session_id.clone(),
                frames_sent: 1,
                frames_received: 1,
                bytes_synced: 256,
                leaves_verified: 1,
                peer_errors: 0,
                transport_mode: Some("gatt".to_owned()),
                spool_queued: 4,
                spool_control: 2,
                spool_bulk: 2,
                spool_tombstones: 1,
            },
            now_mono,
            now_wall,
            None,
        );
        assert!(ok_resp.accepted);
        assert!(!ok_resp.should_stop);

        let bad_resp = sup.record_worker_sync(
            EgressTier::LanVpnMesh,
            &ProximityWorkerSyncReq {
                session_id,
                frames_sent: 2,
                frames_received: 2,
                bytes_synced: 512,
                leaves_verified: 2,
                peer_errors: 0,
                transport_mode: Some("l2cap_coc".to_owned()),
                spool_queued: 1,
                spool_control: 2,
                spool_bulk: 1,
                spool_tombstones: 9,
            },
            now_mono,
            now_wall,
            None,
        );
        assert!(!bad_resp.accepted);
        assert!(bad_resp.should_stop);

        let st = sup.status(now_mono, now_wall);
        assert_eq!(st.spool_queued, 4);
        assert_eq!(st.spool_control, 2);
        assert_eq!(st.spool_bulk, 2);
        assert_eq!(st.spool_tombstones, 1);

        let expired = sup.status(now_mono + Duration::from_secs(61), now_wall);
        assert!(!expired.active);
        assert_eq!(expired.session_id, None);
        assert_eq!(expired.queued_payloads, 0);
        assert_eq!(expired.queued_bytes, 0);
        assert_eq!(expired.badge, None);
        Ok(())
    }

    #[test]
    fn proximity_path_and_change_id_enforce_length_cap_variation_selectors_and_reserved_stems() {
        let oversized = format!("/tmp/{}", "a".repeat(MAX_PROXIMITY_PATH_BYTES));
        assert!(validate_clean_path(Path::new(&oversized), "state_dir").is_err());

        for bad in [
            "   ",
            "/tmp/vs\u{FE0F}dir",
            "/tmp/vs\u{E0100}dir",
            "/tmp/CON",
            "/tmp/CONIN$",
            "/tmp/CONIN$/proximity.sock",
            "/tmp/NUL/state",
            "/tmp/COM0/state",
            "/tmp/LPT0.sock",
            "/tmp/CONOUT$.sock",
            "/tmp/CON .sock",
        ] {
            assert!(
                validate_clean_path(Path::new(bad), "worker_sock").is_err(),
                "expected rejection for path {bad:?}"
            );
        }

        for reserved in [
            "CON",
            "CONIN$",
            "CONOUT$",
            "COM0",
            "LPT0",
            "conout$.sock",
            "CON .sock",
        ] {
            assert!(
                is_windows_reserved_stem(reserved),
                "expected reserved stem match for {reserved:?}"
            );
            assert!(!is_safe_change_id(reserved));
        }

        assert!(validate_clean_path(Path::new("/tmp/srx-proximity.sock"), "worker_sock").is_ok());
        assert!(is_safe_change_id("chg-wave52"));
    }

    #[test]
    fn validate_clean_path_rejects_leading_and_padded_dash_option_injection() {
        for bad in ["-sock", "--ttl", "  -state", "\t--worker-sock"] {
            assert!(
                validate_clean_path(Path::new(bad), "worker_sock").is_err(),
                "expected dash option injection rejection for {bad:?}"
            );
        }
    }
}
