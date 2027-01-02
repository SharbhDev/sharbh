#![forbid(unsafe_code)]

//! Control-plane supervisor for the compute and inference mesh (`design/mesh.md`).
//!
//! Keeps `iroh` and `rustls` completely out of `srxd`. Handles fail-closed `AirgapLocal`
//! exclusion, decoupled `SIGKILL` + bounded OS reap outside SQLite locks, `60 s` monotonic
//! plus wall-clock donor cooldown, atomic rename-before-`BLAKE3` staged blob verification, and
//! safe-Rust donor host health checks.

use serde::{Deserialize, Serialize};
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, KernelError, LeaseOrigin, OutboxSeq,
    ResourceGrant, ResourceLeaseBroker, ResourcePriority, ResourceRequest, SlotDecision, WorkerId,
    to_jcs,
};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, MeshPolicyContext, PolicyContext,
    PolicyRequest, PolicyVerdict, SurfaceKind, TrustRank,
};
use srx_proto::{
    CapacityProbeReq, CapacityProbeResp, DonorProfile, EgressTier, HoldReason, MeshHopTrailer,
    MeshPeerTrustUpdateReq, MeshTrustTier, PressureLevel, SandboxTier, SessionId, TryReserveReq,
    TryReserveResp, is_invisible_format,
};
use srx_store::{AuditStore, KernelStore};
use srx_sys::{ConfinedDir, NativeFs};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

use crate::sup::{MESH_DONOR_COOLDOWN_SECS, WORKER_ID_MESH_NET};

/// Maximum donor pause duration accepted by `CMD_MESH_PAUSE` (`24 h`).
pub const MAX_MESH_PAUSE_SECS: u64 = 86_400;

/// Maximum staged mesh blob size accepted by [`verify_staged_blob_atomic`] (`256 MiB`).
pub const MAX_VERIFIED_STAGED_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum paired peer keys accepted in allowlists and peer-trust maps.
pub const MAX_ALLOWED_MESH_PEERS: usize = 256;

/// Maximum requested mesh lease TTL in milliseconds (`1 h`).
pub const MAX_MESH_LEASE_TTL_MS: u32 = 3_600_000;

/// Maximum active heartbeat entries tracked by [`MeshSupervisor`].
pub const MAX_ACTIVE_HEARTBEATS: usize = 4_096;

/// Maximum distinct job IDs retained by [`MeshSupervisor::record_job_hop`].
pub const MAX_RECORDED_JOB_HOPS_JOBS: usize = 1_024;

/// Maximum hop trailers retained per job ID.
pub const MAX_HOPS_PER_JOB: usize = 64;

/// Maximum paired peers probed per compute-mesh offload request (`design/mesh.md`).
pub const MAX_MESH_PROBE_PEERS: usize = 16;

/// Default inbound probe token-bucket rate limit per peer per second.
pub const DEFAULT_PROBE_RATE_PER_SEC: u32 = 10;

/// Maximum distinct peers tracked simultaneously inside [`MeshPeerRateLimiter`].
pub const MAX_RATE_LIMIT_PEERS: usize = 1_024;

/// Heartbeat TTL in milliseconds (`15 s`, matching `srx_collab::compute::MESH_HEARTBEAT_TTL_MS`).
pub const MESH_HEARTBEAT_TTL_MS: u64 = 15_000;

/// Heartbeat TTL in nanoseconds (`15 s`).
pub const MESH_HEARTBEAT_TTL_NS: i64 = 15_000_000_000;

const BLOB_HASH_BUF_BYTES: usize = 64 * 1024;
const MAX_JOB_ID_BYTES: usize = 128;
#[cfg(target_os = "macos")]
const MAX_HOST_PROBE_OUTPUT_BYTES: usize = 8 * 1024;
const MAX_HOST_PROBE_FILE_BYTES: usize = 8 * 1024;
const MAX_SYSFS_POWER_SUPPLY_ENTRIES: usize = 64;
#[cfg(target_os = "macos")]
const HOST_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn read_bounded_sys_file(path: &Path, max_bytes: usize) -> Option<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(srx_sys::UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn probe_linux_power_supply_dir(dir: &Path) -> Option<bool> {
    if let Some(online) =
        read_bounded_sys_file(&dir.join("AC").join("online"), MAX_HOST_PROBE_FILE_BYTES)
    {
        return Some(online.trim() == "0");
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.take(MAX_SYSFS_POWER_SUPPLY_ENTRIES).flatten() {
        let entry_path = entry.path();
        let Some(kind) = read_bounded_sys_file(&entry_path.join("type"), 64) else {
            continue;
        };
        if kind.trim() == "Mains" {
            let online =
                read_bounded_sys_file(&entry_path.join("online"), MAX_HOST_PROBE_FILE_BYTES)?;
            return Some(online.trim() == "0");
        }
    }
    None
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn run_bounded_host_probe(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Option<String> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let reader = std::thread::spawn(move || {
        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut buf = Vec::new();
        let res = stdout.take(limit).read_to_end(&mut buf);
        res.ok().map(|_| buf)
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let buf_opt = reader.join().ok().flatten();
    let status = status?;
    if !status.success() {
        return None;
    }
    let buf = buf_opt?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Safe-Rust snapshot of donor host battery, thermal, and memory pressure headroom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DonorHostHealth {
    pub total_ram_mib: Option<u64>,
    pub on_battery: Option<bool>,
    pub memory_pressure_elevated: bool,
}

/// Evaluates donor host health using safe Rust only (`#![forbid(unsafe_code)]`).
pub fn probe_donor_health() -> DonorHostHealth {
    let total_ram_mib = srx_sys::memory::total_memory_bytes()
        .ok()
        .map(|b| b / (1024 * 1024));
    #[cfg(target_os = "linux")]
    let (on_battery, memory_pressure_elevated) = {
        let on_batt = probe_linux_power_supply_dir(Path::new("/sys/class/power_supply"));
        let psi_high = read_bounded_sys_file(
            Path::new("/proc/pressure/memory"),
            MAX_HOST_PROBE_FILE_BYTES,
        )
        .is_some_and(|s| s.contains("some avg10=") && !s.contains("avg10=0.00"));
        (on_batt, psi_high)
    };
    #[cfg(target_os = "macos")]
    let total_ram_mib = total_ram_mib.or_else(|| {
        run_bounded_host_probe(
            "sysctl",
            &["-n", "hw.memsize"],
            HOST_PROBE_TIMEOUT,
            MAX_HOST_PROBE_OUTPUT_BYTES,
        )
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|b| b / (1024 * 1024))
    });
    #[cfg(target_os = "macos")]
    let (on_battery, memory_pressure_elevated) = {
        let on_batt = run_bounded_host_probe(
            "pmset",
            &["-g", "batt"],
            HOST_PROBE_TIMEOUT,
            MAX_HOST_PROBE_OUTPUT_BYTES,
        )
        .map(|s| s.contains("Battery Power"));
        (on_batt, false)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (on_battery, memory_pressure_elevated) = (None, false);

    DonorHostHealth {
        total_ram_mib,
        on_battery,
        memory_pressure_elevated,
    }
}

const MAX_MESH_PATH_BYTES: usize = 4_096;

fn is_invisible_or_control(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn is_windows_reserved_stem(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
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

fn validate_clean_abs_or_rel_path(path: &Path, label: &str) -> Result<(), String> {
    let text = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || text.trim().is_empty()
        || text.len() > MAX_MESH_PATH_BYTES
        || text.trim_start().starts_with('-')
        || text.chars().any(is_invisible_or_control)
        || path.components().any(|c| match c {
            Component::ParentDir => true,
            Component::Normal(seg) => seg.to_str().is_some_and(is_windows_reserved_stem),
            _ => false,
        })
    {
        return Err(format!("invalid {label} path"));
    }
    Ok(())
}

/// Validates that an optional `--tensor-sock` path is clean and not a symlink.
pub fn validate_tensor_sock_path(path: &Path) -> Result<(), String> {
    validate_clean_abs_or_rel_path(path, "tensor_sock")?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "tensor_sock must not be a symlink: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Validates that an optional `--spec-sock` path is clean and not a symlink.
pub fn validate_spec_sock_path(path: &Path) -> Result<(), String> {
    validate_clean_abs_or_rel_path(path, "spec_sock")?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "spec_sock must not be a symlink: {}",
            path.display()
        ));
    }
    Ok(())
}

fn is_valid_peer_hex(raw: &str) -> bool {
    if raw.len() != 64 || !raw.is_ascii() {
        return false;
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let Some(hi) = decode_hex_nibble(bytes[idx * 2]) else {
            return false;
        };
        let Some(lo) = decode_hex_nibble(bytes[idx * 2 + 1]) else {
            return false;
        };
        *slot = (hi << 4) | lo;
    }
    if out.iter().all(|&b| b == 0) {
        return false;
    }
    if let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&out)
        && vk.is_weak()
    {
        return false;
    }
    true
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Atomically renames `staged_path` out of `srx-mesh`'s writable directory BEFORE computing
/// and verifying its `BLAKE3` digest (`design/mesh.md`, `ADR-0016` persistent-mesh amendment).
pub fn verify_staged_blob_atomic(
    staged_path: &Path,
    verified_dir: &Path,
    expected_blake3_hex: &str,
) -> Result<PathBuf, String> {
    validate_clean_abs_or_rel_path(staged_path, "staged_path")?;
    validate_clean_abs_or_rel_path(verified_dir, "verified_dir")?;
    if expected_blake3_hex.len() != 64
        || !expected_blake3_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !expected_blake3_hex.bytes().any(|b| b != b'0')
    {
        return Err("expected_blake3_hex must be 64 non-zero lowercase hex chars".to_owned());
    }

    let staged_meta = fs::symlink_metadata(staged_path)
        .map_err(|e| format!("stat staged blob {}: {e}", staged_path.display()))?;
    if staged_meta.file_type().is_symlink() || !staged_meta.file_type().is_file() {
        return Err("staged blob must be a non-symlink regular file".to_owned());
    }
    if staged_meta.len() > MAX_VERIFIED_STAGED_BLOB_BYTES {
        return Err(format!(
            "staged blob exceeds {MAX_VERIFIED_STAGED_BLOB_BYTES} bytes"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if staged_meta.nlink() != 1 {
            return Err("staged blob must not have multiple hardlinks".to_owned());
        }
    }

    if let Ok(meta) = fs::symlink_metadata(verified_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("verified_dir must be a non-symlink directory".to_owned());
    }
    srx_sys::ensure_private_dir(verified_dir, "verified_dir")
        .map_err(|err| format!("prepare verified_dir {}: {err}", verified_dir.display()))?;

    let dest_name = format!("{expected_blake3_hex}.blob");
    let dest = verified_dir.join(&dest_name);
    match fs::symlink_metadata(&dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Ok(_) => return Err("verified destination blob already exists".to_owned()),
        Err(e) => return Err(format!("stat destination blob {}: {e}", dest.display())),
    }

    fs::rename(staged_path, &dest)
        .map_err(|e| format!("atomic rename out of staging dir failed: {e}"))?;

    let verify_res = (|| -> Result<(), String> {
        let root = ConfinedDir::open(verified_dir).map_err(|e| e.to_string())?;
        let mut file = NativeFs
            .open_read_nofollow_under(&root, &dest_name)
            .map_err(|e| format!("open renamed blob {}: {e}", dest.display()))?;
        let fmeta = file
            .metadata()
            .map_err(|e| format!("fstat renamed blob {}: {e}", dest.display()))?;
        if !fmeta.is_file() {
            return Err("renamed blob is not a regular file".to_owned());
        }
        if fmeta.len() > MAX_VERIFIED_STAGED_BLOB_BYTES {
            return Err(format!(
                "renamed blob exceeds {MAX_VERIFIED_STAGED_BLOB_BYTES} bytes"
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fmeta.nlink() != 1 {
                return Err("renamed blob must not have multiple hardlinks".to_owned());
            }
            let _ = srx_sys::harden_regular_file_mode_0600(&dest, "verified-blob");
        }

        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; BLOB_HASH_BUF_BYTES];
        let mut total = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("read renamed blob {}: {e}", dest.display()))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| "renamed blob length overflow".to_owned())?;
            if total > MAX_VERIFIED_STAGED_BLOB_BYTES {
                return Err(format!(
                    "renamed blob exceeds {MAX_VERIFIED_STAGED_BLOB_BYTES} bytes"
                ));
            }
            hasher.update(&buf[..n]);
        }
        let actual_hex = hasher.finalize().to_hex();
        if actual_hex.as_str() != expected_blake3_hex {
            return Err(format!(
                "BLAKE3 digest mismatch after atomic rename: expected {expected_blake3_hex}, got {actual_hex}"
            ));
        }
        Ok(())
    })();

    if let Err(err) = verify_res {
        let _ = srx_sys::remove_regular_file_nofollow(&dest, "verified-blob");
        return Err(err);
    }
    Ok(dest)
}

fn record_mesh_audit(
    audit: Option<&AuditStore>,
    event_kind: &str,
    peer_short_id: Option<&str>,
    hold_reason: Option<&str>,
    now_ns: i64,
) {
    let Some(store) = audit else {
        return;
    };
    let payload = serde_json::json!({
        "event_kind": event_kind,
        "peer_short_id": peer_short_id,
        "lease_origin": "local",
        "transport_path": "iroh_mesh",
        "hold_reason": hold_reason,
        "bytes_transferred": 0,
        "duration_ms": 0,
    });
    let Ok(payload_jcs) = to_jcs(&payload) else {
        return;
    };
    let next_seq = store
        .head_hash()
        .map(|(seq, _)| seq.saturating_add(1))
        .unwrap_or(1);
    let _ = store.append_idempotent(&AuditOutboxEntry {
        outbox_seq: OutboxSeq(next_seq),
        event_id: uuid::Uuid::now_v7(),
        category: AuditCategory::MeshEvent,
        actor: WORKER_ID_MESH_NET.0.to_string(),
        payload_jcs,
        created_ns: now_ns,
    });
}

/// Maps configured `SandboxTier` to the strongest tier enforced by local spawn backends.
///
/// `LocalSandboxProvider::spawn()` never launches a microVM yet, so `Tier1MicroVm` fails closed
/// to `Tier2OsSandbox` when evaluating Cedar `inv-15b`.
pub fn enforceable_donor_sandbox_tier(configured: SandboxTier) -> SandboxTier {
    match configured {
        SandboxTier::Tier1MicroVm => SandboxTier::Tier2OsSandbox,
        other => other,
    }
}

fn sandbox_tier_label(tier: SandboxTier) -> &'static str {
    match tier {
        SandboxTier::Tier1MicroVm => "Tier1MicroVm",
        SandboxTier::Tier2OsSandbox => "Tier2OsSandbox",
        SandboxTier::Tier3WorktreeOnly => "Tier3WorktreeOnly",
    }
}

fn mesh_trust_tier_label(tier: MeshTrustTier) -> &'static str {
    match tier {
        MeshTrustTier::PersonalFleet => "PersonalFleet",
        MeshTrustTier::TeamPeer => "TeamPeer",
    }
}

fn donor_profile_label(profile: DonorProfile) -> &'static str {
    match profile {
        DonorProfile::Off => "Off",
        DonorProfile::Opportunistic => "Opportunistic",
        DonorProfile::Dedicated => "Dedicated",
    }
}

/// Optional pipeline shard link attributes evaluated against Cedar `inv-15f`.
#[derive(Debug, Clone, Copy)]
pub struct MeshShardPolicyOpts<'a> {
    pub shard_id: &'a str,
    pub link_wired: bool,
    pub rtt_us: i64,
    pub bandwidth_mbps: i64,
}

/// Optional `LocalPrivate` policy inputs supplied by `CMD_MESH_STREAM_INFER`.
#[derive(Debug, Clone, Copy)]
pub struct MeshInferPolicyOpts<'a> {
    pub is_local_private: bool,
    pub private_scope: &'a str,
    pub runtime_class: &'a str,
}

impl Default for MeshInferPolicyOpts<'_> {
    fn default() -> Self {
        Self {
            is_local_private: false,
            private_scope: "local-only",
            runtime_class: "LocalUnverified",
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_mesh_cedar(
    policy: &CedarPolicyEngine,
    egress: EgressTier,
    sandbox_tier: SandboxTier,
    action: &str,
    principal_type: &str,
    principal_id: &str,
    resource_type: &str,
    resource_id: &str,
    peer: Option<&MeshPeerTrustUpdateReq>,
    infer_opts: MeshInferPolicyOpts<'_>,
    now_ns: i64,
) -> Result<(), String> {
    let effective_tier = enforceable_donor_sandbox_tier(sandbox_tier);
    let trust_tier = peer
        .map(|p| mesh_trust_tier_label(p.trust_tier))
        .unwrap_or("TeamPeer");
    let req = PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: principal_id.to_owned(),
        action: action.to_owned(),
        resource_type: resource_type.to_owned(),
        resource_id: resource_id.to_owned(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::SupervisedWave,
            sandbox_tier: effective_tier,
            egress_tier: egress,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            source_trust_rank: TrustRank::VerifiedArtifact,
            action_risk: ActionRisk::ExternalMutation,
            target_is_pinned_llm_provider: false,
            has_verified_tier3_override: false,
            human_approved: false,
            hardware_biometric_verified: true,
            voice_confirmed: false,
            pinned_allowlist_match: true,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::DesktopGui,
            peer_role: "Member".to_owned(),
            peer_verified: peer.is_some(),
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            declassification: None,
            expected_source_digest: None,
        },
    };
    let mesh_ctx = MeshPolicyContext {
        principal_peer_trust_tier: trust_tier.to_owned(),
        target_peer_id: (resource_type == "Peer").then(|| resource_id.to_owned()),
        target_peer_surface_kind: None,
        target_peer_role: Some("Member".to_owned()),
        target_peer_trust_tier: (resource_type == "Peer").then(|| trust_tier.to_owned()),
        target_peer_verified: peer.is_some(),
        target_peer_revoked: false,
        job_id: (resource_type == "MeshJob").then(|| resource_id.to_owned()),
        job_trust_tier: (resource_type == "MeshJob").then(|| trust_tier.to_owned()),
        job_clean_head: false,
        mesh_is_local_private: infer_opts.is_local_private,
        mesh_private_scope: infer_opts.private_scope.to_owned(),
        mesh_runtime_class: infer_opts.runtime_class.to_owned(),
        mesh_allow_compute: peer.is_some_and(|p| p.allow_compute),
        mesh_allow_infer: peer.is_some_and(|p| p.allow_infer),
        donor_sandbox_tier: sandbox_tier_label(effective_tier).to_owned(),
        ..MeshPolicyContext::default()
    };
    match policy.evaluate_with_mesh(&req, &mesh_ctx, now_ns) {
        Ok(dec) if dec.verdict == PolicyVerdict::Permit => Ok(()),
        Ok(dec) => Err(format!(
            "mesh Cedar policy denied {action}: {:?}",
            dec.verdict
        )),
        Err(e) => Err(format!("mesh Cedar policy error for {action}: {e}")),
    }
}

fn is_valid_mesh_peer_id(peer_id: &str) -> bool {
    !peer_id.is_empty()
        && peer_id.len() <= 128
        && !peer_id
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        && peer_id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
        })
}

/// Deduplicates, sorts deterministically, and caps paired peer IDs at [`MAX_MESH_PROBE_PEERS`].
pub fn select_mesh_probe_peers(peer_ids: &[String]) -> Vec<String> {
    let mut unique = std::collections::BTreeSet::new();
    for id in peer_ids {
        if is_valid_mesh_peer_id(id) {
            unique.insert(id.clone());
        }
    }
    unique.into_iter().take(MAX_MESH_PROBE_PEERS).collect()
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens_milli: u64,
    capacity_milli: u64,
    refill_per_sec: u64,
    last_ms: u64,
}

impl TokenBucket {
    fn new(capacity_per_sec: u32, now_ms: u64) -> Self {
        let cap = u64::from(capacity_per_sec).saturating_mul(1_000);
        Self {
            tokens_milli: cap,
            capacity_milli: cap,
            refill_per_sec: u64::from(capacity_per_sec),
            last_ms: now_ms,
        }
    }

    fn is_idle_full(&self, now_ms: u64) -> bool {
        if self.refill_per_sec == 0 {
            return false;
        }
        let elapsed_ms = now_ms.saturating_sub(self.last_ms);
        let add = elapsed_ms.saturating_mul(self.refill_per_sec);
        self.tokens_milli.saturating_add(add) >= self.capacity_milli
    }

    fn try_consume_one(&mut self, now_ms: u64) -> bool {
        let elapsed_ms = now_ms.saturating_sub(self.last_ms);
        if elapsed_ms > 0 {
            let add = elapsed_ms.saturating_mul(self.refill_per_sec);
            self.tokens_milli = self
                .tokens_milli
                .saturating_add(add)
                .min(self.capacity_milli);
            self.last_ms = now_ms;
        }
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}

/// Per-peer token-bucket probe rate limiter protecting donor SQLite admission from floods.
#[derive(Debug, Clone)]
pub struct MeshPeerRateLimiter {
    probe_rate: u32,
    probes: BTreeMap<String, TokenBucket>,
}

impl Default for MeshPeerRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_PROBE_RATE_PER_SEC)
    }
}

impl MeshPeerRateLimiter {
    /// Creates a limiter allowing `probe_rate` probes per second per peer.
    pub fn new(probe_rate: u32) -> Self {
        Self {
            probe_rate,
            probes: BTreeMap::new(),
        }
    }

    /// Checks and consumes one probe token for `peer_id` at `now_ms`.
    pub fn check_probe(&mut self, peer_id: &str, now_ms: u64) -> Result<(), String> {
        if !is_valid_mesh_peer_id(peer_id) {
            return Err(format!("invalid mesh peer_id '{peer_id}'"));
        }
        if !self.probes.contains_key(peer_id) && self.probes.len() >= MAX_RATE_LIMIT_PEERS {
            let idle_victim = self
                .probes
                .iter()
                .filter(|(_, bucket)| bucket.is_idle_full(now_ms))
                .min_by_key(|(k, bucket)| (bucket.last_ms, k.as_str()))
                .map(|(k, _)| k.clone());
            if let Some(victim) = idle_victim {
                self.probes.remove(&victim);
            } else {
                return Err(format!(
                    "probe rate limiter table saturated ({MAX_RATE_LIMIT_PEERS} active peers)"
                ));
            }
        }
        let rate = self.probe_rate;
        let bucket = self
            .probes
            .entry(peer_id.to_owned())
            .or_insert_with(|| TokenBucket::new(rate, now_ms));
        if bucket.try_consume_one(now_ms) {
            Ok(())
        } else {
            Err(format!(
                "probe rate limit ({rate}/s) exceeded for '{peer_id}'"
            ))
        }
    }
}

/// Resident daemon supervisor tracking compute-mesh enablement, pauses, cooldowns, and hops.
pub struct MeshSupervisor {
    pub enabled: bool,
    pub donor_profile: DonorProfile,
    pub paused_until_mono: Option<Instant>,
    pub paused_until_ns: Option<i64>,
    pub cooldown_until_mono: Option<Instant>,
    pub cooldown_until_ns: Option<i64>,
    pub relay_utc_day: String,
    pub relay_bytes_today: u64,
    pub rate_limiter: MeshPeerRateLimiter,
    active_worker: Option<Child>,
    peer_trust: BTreeMap<[u8; 16], MeshPeerTrustUpdateReq>,
    job_hops: BTreeMap<String, Vec<MeshHopTrailer>>,
    heartbeats: BTreeMap<[u8; 16], i64>,
    lease_peers: BTreeMap<[u8; 16], [u8; 16]>,
    lease_grants: BTreeMap<[u8; 16], uuid::Uuid>,
    pending_release_grants: Vec<uuid::Uuid>,
}

impl Default for MeshSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshSupervisor {
    /// Creates a default-off, `0 MiB`-RSS `MeshSupervisor`.
    pub fn new() -> Self {
        Self {
            enabled: false,
            donor_profile: DonorProfile::Off,
            paused_until_mono: None,
            paused_until_ns: None,
            cooldown_until_mono: None,
            cooldown_until_ns: None,
            relay_utc_day: "1970-01-01".to_owned(),
            relay_bytes_today: 0,
            rate_limiter: MeshPeerRateLimiter::default(),
            active_worker: None,
            peer_trust: BTreeMap::new(),
            job_hops: BTreeMap::new(),
            heartbeats: BTreeMap::new(),
            lease_peers: BTreeMap::new(),
            lease_grants: BTreeMap::new(),
            pending_release_grants: Vec::new(),
        }
    }

    /// Stops any spawned `srx-mesh` worker process cleanly.
    pub fn stop_worker(&mut self) {
        if let Some(mut child) = self.active_worker.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Enables compute-mesh mode unless blocked by [`EgressTier::AirgapLocal`].
    pub fn enable(
        &mut self,
        egress: EgressTier,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        if egress == EgressTier::AirgapLocal {
            self.enabled = false;
            self.stop_worker();
            record_mesh_audit(
                audit,
                "enable_denied_airgap",
                None,
                Some("PolicyDenied"),
                now_ns,
            );
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        self.enabled = true;
        if self.donor_profile == DonorProfile::Off {
            self.donor_profile = DonorProfile::Opportunistic;
        }
        record_mesh_audit(audit, "enabled", None, None, now_ns);
        Ok(serde_json::json!({
            "enabled": true,
            "donor_profile": self.donor_profile,
        }))
    }

    /// Disables compute-mesh mode and stops any active `srx-mesh` child process.
    pub fn disable(&mut self, now_ns: i64, audit: Option<&AuditStore>) -> serde_json::Value {
        self.enabled = false;
        self.donor_profile = DonorProfile::Off;
        self.stop_worker();
        record_mesh_audit(audit, "disabled", None, None, now_ns);
        serde_json::json!({
            "enabled": false,
            "iroh_rss_mib": 0,
        })
    }

    /// Fails closed immediately whenever `EgressTier` switches to `AirgapLocal`.
    pub fn on_egress_change(
        &mut self,
        egress: EgressTier,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) {
        if egress == EgressTier::AirgapLocal && (self.enabled || self.active_worker.is_some()) {
            self.enabled = false;
            self.donor_profile = DonorProfile::Off;
            self.stop_worker();
            record_mesh_audit(audit, "airgap_stopped", None, Some("PolicyDenied"), now_ns);
        }
    }

    /// Pauses donor participation for `duration_secs` (`1..=86_400`).
    pub fn pause(
        &mut self,
        duration_secs: u64,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        if duration_secs == 0 || duration_secs > MAX_MESH_PAUSE_SECS {
            return Err(format!(
                "pause duration must be 1..={MAX_MESH_PAUSE_SECS} s"
            ));
        }
        let until_mono = now_mono + Duration::from_secs(duration_secs);
        let until_ns = now_ns.saturating_add(
            i64::try_from(duration_secs)
                .unwrap_or(0)
                .saturating_mul(1_000_000_000),
        );
        self.paused_until_mono = Some(until_mono);
        self.paused_until_ns = Some(until_ns);
        record_mesh_audit(audit, "paused", None, None, now_ns);
        Ok(serde_json::json!({
            "paused_until_ns": until_ns,
            "duration_secs": duration_secs,
        }))
    }

    /// Starts the `60 s` monotonic + wall-clock donor cooldown after evicting a guest lease.
    pub fn start_cooldown(&mut self, now_mono: Instant, now_ns: i64) {
        self.cooldown_until_mono = Some(now_mono + Duration::from_secs(MESH_DONOR_COOLDOWN_SECS));
        self.cooldown_until_ns =
            Some(now_ns.saturating_add((MESH_DONOR_COOLDOWN_SECS as i64) * 1_000_000_000));
    }

    /// Returns whether the donor is currently in post-eviction cooldown.
    pub fn is_in_cooldown(&self, now_mono: Instant, now_ns: i64) -> bool {
        let mono_active = self
            .cooldown_until_mono
            .is_some_and(|until| now_mono < until);
        let wall_active = self.cooldown_until_ns.is_some_and(|until| now_ns < until);
        mono_active || wall_active
    }

    /// Updates trust tier and capability flags for a paired peer.
    pub fn update_peer_trust(
        &mut self,
        req: MeshPeerTrustUpdateReq,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) {
        if req.device_id == [0u8; 16] {
            return;
        }
        if self.peer_trust.len() >= MAX_ALLOWED_MESH_PEERS
            && !self.peer_trust.contains_key(&req.device_id)
        {
            return;
        }
        let short_id = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            req.device_id[0], req.device_id[1], req.device_id[2], req.device_id[3]
        );
        self.peer_trust.insert(req.device_id, req);
        record_mesh_audit(audit, "peer_trust_updated", Some(&short_id), None, now_ns);
    }

    /// Hydrates persisted `mesh_peer_trust` rows at daemon startup without emitting audit noise.
    pub fn hydrate_peer_trust(&mut self, rows: Vec<MeshPeerTrustUpdateReq>) {
        for req in rows {
            if req.device_id == [0u8; 16] {
                continue;
            }
            if self.peer_trust.len() >= MAX_ALLOWED_MESH_PEERS
                && !self.peer_trust.contains_key(&req.device_id)
            {
                break;
            }
            self.peer_trust.insert(req.device_id, req);
        }
    }

    /// Returns whether an `srx-mesh` worker child process is currently tracked.
    pub fn has_active_worker(&self) -> bool {
        self.active_worker.is_some()
    }

    /// Spawns `srx-mesh` if `bin_path` exists and `egress != AirgapLocal`.
    ///
    /// Returns `Ok(false)` when the optional binary is absent so non-mesh builds stay at `0 MiB` RSS.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_worker_if_present(
        &mut self,
        bin_path: &Path,
        store_dir: &Path,
        data_dir: &Path,
        staging_dir: &Path,
        worker_sock: &Path,
        egress: EgressTier,
        allowed_peers_hex: &[String],
        enable_tensor: bool,
        tensor_sock: Option<&Path>,
    ) -> Result<bool, String> {
        self.spawn_worker_with_sockets(
            bin_path,
            store_dir,
            data_dir,
            staging_dir,
            worker_sock,
            egress,
            allowed_peers_hex,
            enable_tensor,
            tensor_sock,
            None,
        )
    }

    /// Spawns `srx-mesh` with optional `--tensor-sock` and `--spec-sock` worker sockets.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_worker_with_sockets(
        &mut self,
        bin_path: &Path,
        store_dir: &Path,
        data_dir: &Path,
        staging_dir: &Path,
        worker_sock: &Path,
        egress: EgressTier,
        allowed_peers_hex: &[String],
        enable_tensor: bool,
        tensor_sock: Option<&Path>,
        spec_sock: Option<&Path>,
    ) -> Result<bool, String> {
        if egress == EgressTier::AirgapLocal {
            self.stop_worker();
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        if enable_tensor && egress == EgressTier::InternetRelay {
            return Err(
                "enable_tensor is forbidden under InternetRelay (wired LanVpnMesh only)".to_owned(),
            );
        }
        if tensor_sock.is_some() && !enable_tensor {
            return Err("tensor_sock requires enable_tensor=true".to_owned());
        }
        validate_clean_abs_or_rel_path(bin_path, "bin_path")?;
        validate_clean_abs_or_rel_path(store_dir, "store_dir")?;
        validate_clean_abs_or_rel_path(data_dir, "data_dir")?;
        validate_clean_abs_or_rel_path(staging_dir, "staging_dir")?;
        validate_clean_abs_or_rel_path(worker_sock, "worker_sock")?;
        if let Some(ts) = tensor_sock {
            validate_tensor_sock_path(ts)?;
        }
        if let Some(ss) = spec_sock {
            validate_spec_sock_path(ss)?;
        }
        if allowed_peers_hex.len() > MAX_ALLOWED_MESH_PEERS {
            return Err(format!(
                "allowed_peers count {} exceeds cap {MAX_ALLOWED_MESH_PEERS}",
                allowed_peers_hex.len()
            ));
        }
        for hex in allowed_peers_hex {
            if !is_valid_peer_hex(hex) {
                return Err("invalid allowed_peer hex entry".to_owned());
            }
        }
        match fs::symlink_metadata(bin_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(format!(
                        "srx-mesh bin_path must be a regular non-symlink file: {}",
                        bin_path.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("stat bin_path {}: {e}", bin_path.display())),
        }
        for (dir_path, label) in [
            (store_dir, "store_dir"),
            (data_dir, "data_dir"),
            (staging_dir, "staging_dir"),
        ] {
            if let Ok(meta) = fs::symlink_metadata(dir_path)
                && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
            {
                return Err(format!(
                    "{label} must be a regular non-symlink directory: {}",
                    dir_path.display()
                ));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(worker_sock)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "worker_sock must not be a symlink: {}",
                worker_sock.display()
            ));
        }
        self.stop_worker();
        let egress_str = match egress {
            EgressTier::AirgapLocal => "airgap-local",
            EgressTier::LanVpnMesh => "lan-vpn-mesh",
            EgressTier::InternetRelay => "internet-relay",
        };
        let mut cmd = std::process::Command::new(bin_path);
        cmd.env_clear();
        for key in ["PATH", "HOME", "TMPDIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd.args(["--store-dir"])
            .arg(store_dir)
            .args(["--data-dir"])
            .arg(data_dir)
            .args(["--staging-dir"])
            .arg(staging_dir)
            .args(["--worker-sock"])
            .arg(worker_sock)
            .args(["--egress", egress_str])
            .args(srx_sys::parent_pid_args());
        for hex in allowed_peers_hex {
            cmd.args(["--allow-peer", hex]);
        }
        if enable_tensor {
            cmd.arg("--enable-tensor");
            if let Some(ts) = tensor_sock {
                cmd.args(["--tensor-sock"]).arg(ts);
            }
        }
        if let Some(ss) = spec_sock {
            cmd.args(["--spec-sock"]).arg(ss);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn srx-mesh worker {}: {e}", bin_path.display()))?;
        self.active_worker = Some(child);
        Ok(true)
    }

    /// Returns the number of configured mesh peer trust entries.
    pub fn paired_peer_count(&self) -> usize {
        self.peer_trust.len()
    }

    fn hex_16(bytes: &[u8; 16]) -> String {
        let mut s = String::with_capacity(32);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn short_hex(bytes: &[u8; 16]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3]
        )
    }

    fn cooldown_remaining_ms(&self, now_mono: Instant, now_ns: i64) -> u32 {
        let mono_ms = self
            .cooldown_until_mono
            .and_then(|u| u.checked_duration_since(now_mono))
            .map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let wall_ms = self
            .cooldown_until_ns
            .map(|u| u.saturating_sub(now_ns) / 1_000_000)
            .filter(|ms| *ms > 0)
            .map(|ms| u32::try_from(ms).unwrap_or(u32::MAX))
            .unwrap_or(0);
        mono_ms.max(wall_ms)
    }

    fn is_paused(&self, now_mono: Instant) -> bool {
        self.paused_until_mono.is_some_and(|u| now_mono < u)
    }

    /// Returns JSON peer list for `CMD_MESH_LIST_PEERS` (`0x0B0D`).
    pub fn list_peers_json(&self) -> serde_json::Value {
        let peers: Vec<serde_json::Value> = self
            .peer_trust
            .values()
            .map(|p| {
                serde_json::json!({
                    "peer_short_id": Self::short_hex(&p.device_id),
                    "device_id": Self::hex_16(&p.device_id),
                    "trust_tier": p.trust_tier,
                    "allow_compute": p.allow_compute,
                    "allow_infer": p.allow_infer,
                    "max_cache_mib": p.max_cache_mib,
                    "online": self.enabled,
                    "active_device": if self.enabled { Some("mesh") } else { None },
                })
            })
            .collect();
        serde_json::json!({ "peers": peers })
    }

    /// Returns whether `lease_id` is an active reserved guest lease tracked by this supervisor.
    pub fn has_active_lease(&self, lease_id: [u8; 16]) -> bool {
        lease_id != [0u8; 16] && self.heartbeats.contains_key(&lease_id)
    }

    /// Returns whether `lease_id` is active and within the `15 s` heartbeat TTL at `now_ns`.
    pub fn has_active_lease_at(&self, lease_id: [u8; 16], now_ns: i64) -> bool {
        lease_id != [0u8; 16]
            && self
                .heartbeats
                .get(&lease_id)
                .is_some_and(|&last_hb| now_ns.saturating_sub(last_hb) <= MESH_HEARTBEAT_TTL_NS)
    }

    /// Reaps leases that missed their `15 s` heartbeat TTL and releases their `KernelStore` grants.
    pub fn reap_expired_leases(
        &mut self,
        store: Option<&KernelStore>,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> usize {
        if let Some(kdb) = store {
            for grant_id in self.pending_release_grants.drain(..) {
                let _ = kdb.release_slot(grant_id, now_ns);
            }
        }
        let expired: Vec<[u8; 16]> = self
            .heartbeats
            .iter()
            .filter(|&(_, &last_hb_ns)| now_ns.saturating_sub(last_hb_ns) > MESH_HEARTBEAT_TTL_NS)
            .map(|(lease_id, _)| *lease_id)
            .collect();
        for lease_id in &expired {
            self.heartbeats.remove(lease_id);
            self.lease_peers.remove(lease_id);
            let grant_id = self
                .lease_grants
                .remove(lease_id)
                .unwrap_or_else(|| uuid::Uuid::from_bytes(*lease_id));
            if let Some(kdb) = store {
                let _ = kdb.release_slot(grant_id, now_ns);
            } else if self.pending_release_grants.len() < MAX_ACTIVE_HEARTBEATS {
                self.pending_release_grants.push(grant_id);
            }
            record_mesh_audit(
                audit,
                "lease_heartbeat_expired",
                Some(&Self::short_hex(lease_id)),
                Some("HeartbeatTimeout"),
                now_ns,
            );
        }
        expired.len()
    }

    /// Returns the paired peer device ID owning an active lease, if any.
    pub fn lease_peer(&self, lease_id: [u8; 16]) -> Option<[u8; 16]> {
        if lease_id == [0u8; 16] {
            return None;
        }
        self.lease_peers.get(&lease_id).copied()
    }

    /// Answers an inbound worker-plane `CapacityProbe` with live donor headroom and cooldown state.
    pub fn answer_capacity_probe(
        &mut self,
        egress: EgressTier,
        req: &CapacityProbeReq,
        now_mono: Instant,
        now_ns: i64,
    ) -> Result<CapacityProbeResp, String> {
        if egress == EgressTier::AirgapLocal {
            self.on_egress_change(egress, now_ns, None);
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        if !self.enabled {
            return Err("compute mesh is disabled".to_owned());
        }
        let now_ms = u64::try_from(now_ns.max(0) / 1_000_000).unwrap_or(0);
        self.rate_limiter
            .check_probe("worker-inbound-probe", now_ms)
            .map_err(|e| format!("probe rate limit exceeded: {e}"))?;
        if self.is_paused(now_mono) || self.is_in_cooldown(now_mono, now_ns) {
            return Ok(CapacityProbeResp {
                probe_id: req.probe_id,
                free_ram_mib: 0,
                free_vram_mib: 0,
                gpu_backend: "none".to_owned(),
                donor_profile: DonorProfile::Off,
                pressure_level: PressureLevel::Nominal,
                cooldown_remaining_ms: self.cooldown_remaining_ms(now_mono, now_ns),
                prefix_warm: false,
            });
        }
        let health = probe_donor_health();
        let pressure_level = if health.memory_pressure_elevated {
            PressureLevel::Elevated
        } else {
            PressureLevel::Nominal
        };
        let (free_ram_mib, free_vram_mib, gpu_backend, donor_profile) = if health
            .memory_pressure_elevated
            || (self.donor_profile == DonorProfile::Opportunistic
                && health.on_battery == Some(true))
        {
            (0, 0, "none", DonorProfile::Off)
        } else {
            let free_ram = health
                .total_ram_mib
                .map(|t| u32::try_from(t / 2).unwrap_or(u32::MAX))
                .unwrap_or(0);
            let free_vram = if cfg!(target_os = "macos") {
                free_ram / 2
            } else {
                0
            };
            let backend = if cfg!(target_os = "macos") {
                "metal"
            } else {
                "cpu"
            };
            (free_ram, free_vram, backend, self.donor_profile)
        };
        Ok(CapacityProbeResp {
            probe_id: req.probe_id,
            free_ram_mib,
            free_vram_mib,
            gpu_backend: gpu_backend.to_owned(),
            donor_profile,
            pressure_level,
            cooldown_remaining_ms: 0,
            prefix_warm: false,
        })
    }

    /// Selects up to `16` peers for `CMD_MESH_PROBE_PEERS` (`0x0B07`).
    pub fn probe_peers(
        &mut self,
        req: CapacityProbeReq,
        now_ms: u64,
    ) -> Result<serde_json::Value, String> {
        if !self.enabled {
            return Err("compute mesh is disabled".to_owned());
        }
        self.rate_limiter
            .check_probe("local-probe", now_ms)
            .map_err(|e| format!("probe rate limit exceeded: {e}"))?;
        let peer_ids: Vec<String> = self.peer_trust.keys().map(Self::short_hex).collect();
        let selected_peers = select_mesh_probe_peers(&peer_ids);
        Ok(serde_json::json!({
            "probe_id": Self::hex_16(&req.probe_id),
            "selected_peers": selected_peers,
            "donor_health": probe_donor_health(),
        }))
    }

    /// Reserves a guest donor lease for `CMD_MESH_TRY_RESERVE` (`0x0B08`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_reserve(
        &mut self,
        store: &KernelStore,
        egress: EgressTier,
        sandbox_tier: SandboxTier,
        policy: &CedarPolicyEngine,
        req: TryReserveReq,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<TryReserveResp, String> {
        let short_id = Self::short_hex(&req.peer_device_id);
        if egress == EgressTier::AirgapLocal {
            self.on_egress_change(egress, now_ns, audit);
            record_mesh_audit(
                audit,
                "reserve_denied_airgap",
                Some(&short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PolicyDenied),
                cooldown_remaining_ms: 0,
            });
        }
        if !self.enabled {
            record_mesh_audit(
                audit,
                "reserve_denied_disabled",
                Some(&short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PolicyDenied),
                cooldown_remaining_ms: 0,
            });
        }
        if self.is_paused(now_mono) || self.is_in_cooldown(now_mono, now_ns) {
            let rem = self.cooldown_remaining_ms(now_mono, now_ns);
            record_mesh_audit(
                audit,
                "reserve_denied_cooldown",
                Some(&short_id),
                Some("DonorCooldown"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::DonorCooldown),
                cooldown_remaining_ms: rem,
            });
        }
        if req.origin == LeaseOrigin::Local
            || req.lease_id == [0u8; 16]
            || req.peer_device_id == [0u8; 16]
            || req.ttl_ms == 0
            || req.ttl_ms > MAX_MESH_LEASE_TTL_MS
        {
            record_mesh_audit(
                audit,
                "reserve_denied_invalid",
                Some(&short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PolicyDenied),
                cooldown_remaining_ms: 0,
            });
        }
        let Some(peer) = self.peer_trust.get(&req.peer_device_id).cloned() else {
            record_mesh_audit(
                audit,
                "reserve_denied_unverified_peer",
                Some(&short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PolicyDenied),
                cooldown_remaining_ms: 0,
            });
        };
        let origin_matches = matches!(
            (req.origin, peer.trust_tier),
            (LeaseOrigin::PersonalMesh, MeshTrustTier::PersonalFleet)
                | (LeaseOrigin::TeamMesh, MeshTrustTier::TeamPeer)
        );
        if !origin_matches {
            record_mesh_audit(
                audit,
                "reserve_denied_origin_mismatch",
                Some(&short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PolicyDenied),
                cooldown_remaining_ms: 0,
            });
        }
        let lease_hex = Self::hex_16(&req.lease_id);
        let policy_allowed = if req.model_id.is_some() {
            evaluate_mesh_cedar(
                policy,
                egress,
                sandbox_tier,
                "OffloadInference",
                "Peer",
                &short_id,
                "Peer",
                "local-donor",
                Some(&peer),
                MeshInferPolicyOpts::default(),
                now_ns,
            )
            .is_ok()
        } else {
            evaluate_mesh_cedar(
                policy,
                egress,
                sandbox_tier,
                "AcceptMeshJob",
                "Peer",
                &short_id,
                "MeshJob",
                &lease_hex,
                Some(&peer),
                MeshInferPolicyOpts::default(),
                now_ns,
            )
            .is_ok()
                || evaluate_mesh_cedar(
                    policy,
                    egress,
                    sandbox_tier,
                    "OffloadInference",
                    "Peer",
                    &short_id,
                    "Peer",
                    "local-donor",
                    Some(&peer),
                    MeshInferPolicyOpts::default(),
                    now_ns,
                )
                .is_ok()
        };
        if !policy_allowed {
            record_mesh_audit(
                audit,
                "reserve_denied_policy",
                Some(&short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PolicyDenied),
                cooldown_remaining_ms: 0,
            });
        }
        self.reap_expired_leases(Some(store), now_ns, audit);
        if self.heartbeats.len() >= MAX_ACTIVE_HEARTBEATS
            && !self.heartbeats.contains_key(&req.lease_id)
        {
            record_mesh_audit(
                audit,
                "reserve_denied_heartbeat_cap",
                Some(&short_id),
                Some("PoolSaturated"),
                now_ns,
            );
            return Ok(TryReserveResp {
                lease_id: req.lease_id,
                granted: false,
                hold_reason: Some(HoldReason::PoolSaturated),
                cooldown_remaining_ms: 0,
            });
        }
        let ttl_ns = i64::from(req.ttl_ms).saturating_mul(1_000_000);
        let res_req = ResourceRequest {
            holder_id: WorkerId(uuid::Uuid::from_bytes(req.lease_id)),
            task_id: None,
            priority: ResourcePriority::BackgroundIo,
            cpu_rss_bytes: req.cpu_rss_bytes,
            gpu_vram_bytes: req.gpu_vram_bytes,
            codec_slots: 0,
            ttl_ns,
            parent_grant_id: None,
            enqueued_ns: now_ns,
            pid: None,
            single_gpu_cap: req.gpu_vram_bytes > 0,
        };
        match store
            .request_slot_or_preempt(&res_req, req.origin, now_ns)
            .map_err(|e| format!("try_reserve broker error: {e}"))?
        {
            SlotDecision::Granted(grant) => {
                self.heartbeats.insert(req.lease_id, now_ns);
                self.lease_peers.insert(req.lease_id, req.peer_device_id);
                self.lease_grants.insert(req.lease_id, grant.grant_id);
                record_mesh_audit(audit, "lease_reserved", Some(&short_id), None, now_ns);
                Ok(TryReserveResp {
                    lease_id: req.lease_id,
                    granted: true,
                    hold_reason: None,
                    cooldown_remaining_ms: 0,
                })
            }
            SlotDecision::Denied | SlotDecision::PreemptRequired { .. } => {
                record_mesh_audit(
                    audit,
                    "reserve_pool_saturated",
                    Some(&short_id),
                    Some("PoolSaturated"),
                    now_ns,
                );
                Ok(TryReserveResp {
                    lease_id: req.lease_id,
                    granted: false,
                    hold_reason: Some(HoldReason::PoolSaturated),
                    cooldown_remaining_ms: 0,
                })
            }
        }
    }

    /// Cancels an active guest lease for `CMD_MESH_CANCEL_LEASE` (`0x0B09`).
    pub fn cancel_lease(
        &mut self,
        store: &KernelStore,
        lease_id: [u8; 16],
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        if lease_id == [0u8; 16] {
            return Err("invalid zero lease_id".to_owned());
        }
        self.heartbeats.remove(&lease_id);
        self.lease_peers.remove(&lease_id);
        let grant_id = self
            .lease_grants
            .remove(&lease_id)
            .unwrap_or_else(|| uuid::Uuid::from_bytes(lease_id));
        store
            .release_slot(grant_id, now_ns)
            .map_err(|e| format!("cancel_lease failed: {e}"))?;
        let short_id = Self::short_hex(&lease_id);
        record_mesh_audit(audit, "lease_cancelled", Some(&short_id), None, now_ns);
        Ok(serde_json::json!({ "cancelled": true }))
    }

    /// Records a liveness heartbeat for `CMD_MESH_HEARTBEAT` (`0x0B0F`).
    pub fn record_heartbeat(&mut self, lease_id: [u8; 16], now_ns: i64) -> serde_json::Value {
        if lease_id == [0u8; 16] {
            return serde_json::json!({ "acked": false, "ttl_ms": 0 });
        }
        let expired = self
            .heartbeats
            .get(&lease_id)
            .is_some_and(|&last_hb| now_ns.saturating_sub(last_hb) > MESH_HEARTBEAT_TTL_NS);
        if expired {
            self.heartbeats.remove(&lease_id);
            self.lease_peers.remove(&lease_id);
            if let Some(grant_id) = self.lease_grants.remove(&lease_id)
                && self.pending_release_grants.len() < MAX_ACTIVE_HEARTBEATS
            {
                self.pending_release_grants.push(grant_id);
            }
            return serde_json::json!({ "acked": false, "ttl_ms": 0, "expired": true });
        }
        if let Some(slot) = self.heartbeats.get_mut(&lease_id) {
            *slot = now_ns;
            serde_json::json!({ "acked": true, "ttl_ms": MESH_HEARTBEAT_TTL_MS })
        } else {
            serde_json::json!({ "acked": false, "ttl_ms": 0 })
        }
    }

    /// Evicts all active guest leases, clears heartbeats, and starts the `60 s` cooldown.
    pub fn evict_guest_leases(
        &mut self,
        store: &KernelStore,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        let released_leases = store
            .release_active_guest_grants(now_ns)
            .map_err(|e| format!("evict_guest_leases failed: {e}"))?;
        self.heartbeats.clear();
        self.lease_peers.clear();
        self.lease_grants.clear();
        self.pending_release_grants.clear();
        self.start_cooldown(now_mono, now_ns);
        record_mesh_audit(audit, "evicted", None, Some("DonorPreempted"), now_ns);
        Ok(serde_json::json!({
            "evicted": true,
            "released_leases": released_leases,
            "cooldown_secs": MESH_DONOR_COOLDOWN_SECS,
        }))
    }

    fn resolve_dispatch_peer(
        &self,
        is_worker_plane: bool,
        peer_device_id: Option<[u8; 16]>,
    ) -> Option<MeshPeerTrustUpdateReq> {
        match peer_device_id {
            Some(id) => self.peer_trust.get(&id).cloned(),
            None if is_worker_plane => None,
            None => self.peer_trust.values().next().cloned(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn gate_dispatch(
        &mut self,
        egress: EgressTier,
        id: &str,
        kind: (&str, &str, &str),
        peer_short_id: &str,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        let (transport_path, event_kind, _denied_kind) = kind;
        if egress == EgressTier::AirgapLocal {
            self.on_egress_change(egress, now_ns, audit);
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        if !self.enabled {
            return Err("compute mesh is disabled".to_owned());
        }
        if self.is_paused(now_mono) || self.is_in_cooldown(now_mono, now_ns) {
            return Err("donor is paused or in post-eviction cooldown".to_owned());
        }
        self.record_job_hop(
            id,
            MeshHopTrailer {
                peer_short_id: peer_short_id.to_owned(),
                transport_path: transport_path.to_owned(),
                active_device: "pending".to_owned(),
                grammar_mode: "constrained".to_owned(),
                cas_sync_ms: 0,
                queue_ms: 0,
                net_rtt_us: 0,
                compute_ms: 0,
                pressure_level: PressureLevel::Nominal,
                abort_reason: None,
            },
        );
        record_mesh_audit(audit, event_kind, Some(peer_short_id), None, now_ns);
        Ok(serde_json::json!({
            "accepted": true,
            "id": id,
            "peer_short_id": peer_short_id,
        }))
    }

    /// Gates compute job submission for `CMD_MESH_SUBMIT_JOB` (`0x0B0A`).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_job_gate(
        &mut self,
        egress: EgressTier,
        sandbox_tier: SandboxTier,
        policy: &CedarPolicyEngine,
        is_worker_plane: bool,
        job_id: &str,
        peer_device_id: Option<[u8; 16]>,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        self.reap_expired_leases(None, now_ns, audit);
        let peer = self.resolve_dispatch_peer(is_worker_plane, peer_device_id);
        let peer_short_id = peer
            .as_ref()
            .map(|p| Self::short_hex(&p.device_id))
            .or_else(|| peer_device_id.as_ref().map(Self::short_hex))
            .unwrap_or_else(|| "unverified".to_owned());
        if egress == EgressTier::AirgapLocal {
            self.on_egress_change(egress, now_ns, audit);
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        if !self.enabled {
            return Err("compute mesh is disabled".to_owned());
        }
        if self.is_paused(now_mono) || self.is_in_cooldown(now_mono, now_ns) {
            return Err("donor is paused or in post-eviction cooldown".to_owned());
        }
        let cedar_res = if is_worker_plane {
            evaluate_mesh_cedar(
                policy,
                egress,
                sandbox_tier,
                "AcceptMeshJob",
                "Peer",
                &peer_short_id,
                "MeshJob",
                job_id,
                peer.as_ref(),
                MeshInferPolicyOpts::default(),
                now_ns,
            )
        } else {
            evaluate_mesh_cedar(
                policy,
                egress,
                sandbox_tier,
                "DispatchMeshJob",
                "User",
                "local-user",
                "Peer",
                &peer_short_id,
                peer.as_ref(),
                MeshInferPolicyOpts::default(),
                now_ns,
            )
        };
        if let Err(err) = cedar_res {
            record_mesh_audit(
                audit,
                "job_denied_policy",
                Some(&peer_short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Err(err);
        }
        self.gate_dispatch(
            egress,
            job_id,
            ("mesh_compute", "job_submitted", "job_denied_policy"),
            &peer_short_id,
            now_mono,
            now_ns,
            audit,
        )
    }

    /// Gates inference streaming for `CMD_MESH_STREAM_INFER` (`0x0B0B`).
    #[allow(clippy::too_many_arguments)]
    pub fn stream_infer_gate(
        &mut self,
        egress: EgressTier,
        sandbox_tier: SandboxTier,
        policy: &CedarPolicyEngine,
        is_worker_plane: bool,
        request_id: &str,
        peer_device_id: Option<[u8; 16]>,
        infer_opts: MeshInferPolicyOpts<'_>,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        self.reap_expired_leases(None, now_ns, audit);
        let peer = self.resolve_dispatch_peer(is_worker_plane, peer_device_id);
        let peer_short_id = peer
            .as_ref()
            .map(|p| Self::short_hex(&p.device_id))
            .or_else(|| peer_device_id.as_ref().map(Self::short_hex))
            .unwrap_or_else(|| "unverified".to_owned());
        if egress == EgressTier::AirgapLocal {
            self.on_egress_change(egress, now_ns, audit);
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        if !self.enabled {
            return Err("compute mesh is disabled".to_owned());
        }
        if self.is_paused(now_mono) || self.is_in_cooldown(now_mono, now_ns) {
            return Err("donor is paused or in post-eviction cooldown".to_owned());
        }
        let principal_type = if is_worker_plane { "Peer" } else { "User" };
        let principal_id = if is_worker_plane {
            peer_short_id.as_str()
        } else {
            "local-user"
        };
        let resource_id = if is_worker_plane {
            "local-donor"
        } else {
            peer_short_id.as_str()
        };
        if let Err(err) = evaluate_mesh_cedar(
            policy,
            egress,
            sandbox_tier,
            "OffloadInference",
            principal_type,
            principal_id,
            "Peer",
            resource_id,
            peer.as_ref(),
            infer_opts,
            now_ns,
        ) {
            record_mesh_audit(
                audit,
                "infer_denied_policy",
                Some(&peer_short_id),
                Some("PolicyDenied"),
                now_ns,
            );
            return Err(err);
        }
        self.gate_dispatch(
            egress,
            request_id,
            ("mesh_infer", "infer_stream_accepted", "infer_denied_policy"),
            &peer_short_id,
            now_mono,
            now_ns,
            audit,
        )
    }

    /// Gates Phase 2 pipeline shard serving against Cedar `inv-15f` (`ServeInferenceShard`).
    #[allow(clippy::too_many_arguments)]
    pub fn serve_inference_shard_gate(
        &mut self,
        egress: EgressTier,
        sandbox_tier: SandboxTier,
        policy: &CedarPolicyEngine,
        is_worker_plane: bool,
        peer_device_id: Option<[u8; 16]>,
        shard_opts: MeshShardPolicyOpts<'_>,
        now_mono: Instant,
        now_ns: i64,
        audit: Option<&AuditStore>,
    ) -> Result<serde_json::Value, String> {
        self.reap_expired_leases(None, now_ns, audit);
        let peer = self.resolve_dispatch_peer(is_worker_plane, peer_device_id);
        let peer_short_id = peer
            .as_ref()
            .map(|p| Self::short_hex(&p.device_id))
            .or_else(|| peer_device_id.as_ref().map(Self::short_hex))
            .unwrap_or_else(|| "unverified".to_owned());
        if egress == EgressTier::AirgapLocal {
            self.on_egress_change(egress, now_ns, audit);
            return Err("compute mesh blocked under AirgapLocal (Cedar inv-15a)".to_owned());
        }
        if !self.enabled {
            return Err("compute mesh is disabled".to_owned());
        }
        if self.is_paused(now_mono) || self.is_in_cooldown(now_mono, now_ns) {
            return Err("donor is paused or in post-eviction cooldown".to_owned());
        }
        if shard_opts.shard_id.is_empty()
            || shard_opts.shard_id.len() > MAX_JOB_ID_BYTES
            || shard_opts
                .shard_id
                .chars()
                .any(|c| c.is_whitespace() || is_invisible_or_control(c))
        {
            return Err("invalid shard_id".to_owned());
        }
        if shard_opts.rtt_us < 0 || shard_opts.bandwidth_mbps <= 0 {
            return Err(
                "invalid shard link metrics: rtt_us must be >= 0 and bandwidth_mbps must be > 0"
                    .to_owned(),
            );
        }
        let effective_tier = enforceable_donor_sandbox_tier(sandbox_tier);
        let trust_tier = peer
            .as_ref()
            .map(|p| mesh_trust_tier_label(p.trust_tier))
            .unwrap_or("TeamPeer");
        let principal_type = if is_worker_plane { "Peer" } else { "User" };
        let principal_id = if is_worker_plane {
            peer_short_id.as_str()
        } else {
            "local-user"
        };
        let req = PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: principal_id.to_owned(),
            action: "ServeInferenceShard".to_owned(),
            resource_type: "InferenceShard".to_owned(),
            resource_id: shard_opts.shard_id.to_owned(),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: effective_tier,
                egress_tier: egress,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                source_trust_rank: TrustRank::VerifiedArtifact,
                action_risk: ActionRisk::ExternalMutation,
                target_is_pinned_llm_provider: false,
                has_verified_tier3_override: false,
                human_approved: false,
                hardware_biometric_verified: true,
                voice_confirmed: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::DesktopGui,
                peer_role: "Member".to_owned(),
                peer_verified: peer.is_some(),
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                declassification: None,
                expected_source_digest: None,
            },
        };
        let mesh_ctx = MeshPolicyContext {
            principal_peer_trust_tier: trust_tier.to_owned(),
            target_peer_verified: peer.is_some(),
            target_peer_revoked: false,
            mesh_allow_infer: peer.is_some_and(|p| p.allow_infer),
            donor_sandbox_tier: sandbox_tier_label(effective_tier).to_owned(),
            shard_id: Some(shard_opts.shard_id.to_owned()),
            shard_trust_tier: trust_tier.to_owned(),
            shard_donor_profile: donor_profile_label(self.donor_profile).to_owned(),
            shard_link_wired: shard_opts.link_wired,
            shard_rtt_us: shard_opts.rtt_us,
            shard_bandwidth_mbps: shard_opts.bandwidth_mbps,
            ..MeshPolicyContext::default()
        };
        match policy.evaluate_with_mesh(&req, &mesh_ctx, now_ns) {
            Ok(dec) if dec.verdict == PolicyVerdict::Permit => {}
            Ok(dec) => {
                record_mesh_audit(
                    audit,
                    "shard_denied_policy",
                    Some(&peer_short_id),
                    Some("PolicyDenied"),
                    now_ns,
                );
                return Err(format!(
                    "mesh Cedar policy denied ServeInferenceShard: {:?}",
                    dec.verdict
                ));
            }
            Err(e) => {
                record_mesh_audit(
                    audit,
                    "shard_denied_policy",
                    Some(&peer_short_id),
                    Some("PolicyDenied"),
                    now_ns,
                );
                return Err(format!(
                    "mesh Cedar policy error for ServeInferenceShard: {e}"
                ));
            }
        }
        self.gate_dispatch(
            egress,
            shard_opts.shard_id,
            (
                "mesh_tensor_shard",
                "inference_shard_accepted",
                "shard_denied_policy",
            ),
            &peer_short_id,
            now_mono,
            now_ns,
            audit,
        )
    }

    /// Records one `MeshHopTrailer` for `srx mesh explain <job_id>`.
    pub fn record_job_hop(&mut self, job_id: &str, trailer: MeshHopTrailer) {
        if job_id.is_empty()
            || job_id.len() > MAX_JOB_ID_BYTES
            || job_id.chars().any(is_invisible_or_control)
        {
            return;
        }
        if self.job_hops.len() >= MAX_RECORDED_JOB_HOPS_JOBS && !self.job_hops.contains_key(job_id)
        {
            return;
        }
        let hops = self.job_hops.entry(job_id.to_owned()).or_default();
        if hops.len() < MAX_HOPS_PER_JOB {
            hops.push(trailer);
        }
    }

    /// Returns a JSON explanation view for `job_id`.
    pub fn explain_job(&self, job_id: &str) -> serde_json::Value {
        let hops = self.job_hops.get(job_id).cloned().unwrap_or_default();
        let hold_reason = hops.last().and_then(|h| h.abort_reason);
        serde_json::json!({
            "job_id": job_id,
            "trace_id": job_id,
            "hops": hops,
            "hold_reason": hold_reason,
        })
    }

    /// Returns a JSON status snapshot matching `srx::mesh::MeshStatusView`.
    pub fn status_json(
        &self,
        now_mono: Instant,
        _now_ns: i64,
        active_leases: usize,
        paired_peers: usize,
    ) -> serde_json::Value {
        let paused_until_ns = match self.paused_until_mono {
            Some(until) if now_mono < until => self.paused_until_ns,
            _ => None,
        };
        serde_json::json!({
            "enabled": self.enabled,
            "donor_profile": self.donor_profile,
            "paused_until_ns": paused_until_ns,
            "relay_utc_day": self.relay_utc_day,
            "relay_bytes_today": self.relay_bytes_today,
            "active_leases": active_leases,
            "paired_peers": paired_peers,
        })
    }

    /// Decoupled preemption admission: never holds the SQLite lock during `SIGKILL`/reap.
    pub fn preempt_and_admit_local<F>(
        &mut self,
        store: &KernelStore,
        req: &ResourceRequest,
        now_mono: Instant,
        now_ns: i64,
        mut reap_victim: F,
    ) -> Result<SlotDecision, KernelError>
    where
        F: FnMut(&ResourceGrant) -> bool,
    {
        match store.request_slot_or_preempt(req, LeaseOrigin::Local, now_ns)? {
            SlotDecision::PreemptRequired { victims } => {
                for victim in &victims {
                    let _reaped = reap_victim(victim);
                    let _ = store.release_slot(victim.grant_id, now_ns);
                }
                self.start_cooldown(now_mono, now_ns);
                store.request_slot_or_preempt(req, LeaseOrigin::Local, now_ns)
            }
            other => Ok(other),
        }
    }
}

impl Drop for MeshSupervisor {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

#[cfg(test)]
mod mesh_decouple_tests {
    use super::*;

    #[test]
    fn select_mesh_probe_peers_dedups_sorts_filters_and_caps() {
        let mut ids: Vec<String> = (0..20).map(|i| format!("peer-{i:02}")).collect();
        ids.push("peer-00".to_owned());
        ids.push("bad\u{202E}peer".to_owned());
        ids.push("bad space".to_owned());
        ids.push(String::new());
        let selected = select_mesh_probe_peers(&ids);
        assert_eq!(selected.len(), MAX_MESH_PROBE_PEERS);
        assert_eq!(selected[0], "peer-00");
        assert_eq!(selected[15], "peer-15");
    }

    #[test]
    fn mesh_peer_rate_limiter_enforces_burst_refill_and_peer_validation() {
        let mut limiter = MeshPeerRateLimiter::new(2);
        assert!(limiter.check_probe("bad peer", 0).is_err());
        assert!(limiter.check_probe("peer-a", 1_000).is_ok());
        assert!(limiter.check_probe("peer-a", 1_000).is_ok());
        assert!(limiter.check_probe("peer-a", 1_000).is_err());
        assert!(limiter.check_probe("peer-a", 1_500).is_ok());
    }

    #[test]
    fn adr0034_mesh_unicode_guard_matches_canonical_predicate() {
        for ch in ['\u{180E}', '\u{3164}', '\u{FFA0}', '\u{202E}', '\u{E0001}'] {
            assert!(
                is_invisible_or_control(ch),
                "mesh guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_or_control('a'));
    }

    #[test]
    fn read_bounded_sys_file_enforces_byte_cap_and_reads_valid_file() {
        let dir = std::env::temp_dir().join(format!("srxd-mesh-sys-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let small = dir.join("online");
        fs::write(&small, "1\n").unwrap_or_else(|e| panic!("write small: {e}"));
        assert_eq!(read_bounded_sys_file(&small, 8).as_deref(), Some("1\n"));

        let big = dir.join("big");
        fs::write(&big, "0123456789").unwrap_or_else(|e| panic!("write big: {e}"));
        assert_eq!(read_bounded_sys_file(&big, 4), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_linux_power_supply_dir_handles_ac_mains_and_entry_cap() {
        let dir = std::env::temp_dir().join(format!("srxd-mesh-ps-{}", uuid::Uuid::now_v7()));
        let ac = dir.join("AC");
        fs::create_dir_all(&ac).unwrap_or_else(|e| panic!("mkdir ac: {e}"));
        fs::write(ac.join("online"), "0\n").unwrap_or_else(|e| panic!("write ac: {e}"));
        assert_eq!(probe_linux_power_supply_dir(&dir), Some(true));

        let _ = fs::remove_dir_all(&ac);
        let mains = dir.join("ADP1");
        fs::create_dir_all(&mains).unwrap_or_else(|e| panic!("mkdir mains: {e}"));
        fs::write(mains.join("type"), "Mains\n").unwrap_or_else(|e| panic!("write type: {e}"));
        fs::write(mains.join("online"), "1\n").unwrap_or_else(|e| panic!("write online: {e}"));
        assert_eq!(probe_linux_power_supply_dir(&dir), Some(false));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_host_probe_enforces_timeout_and_output_cap() {
        let ok =
            run_bounded_host_probe("/bin/sh", &["-c", "printf ok"], Duration::from_secs(2), 16);
        assert_eq!(ok.as_deref(), Some("ok"));

        let over = run_bounded_host_probe(
            "/bin/sh",
            &["-c", "printf '0123456789'"],
            Duration::from_secs(2),
            4,
        );
        assert_eq!(over, None);

        let timed_out =
            run_bounded_host_probe("/bin/sh", &["-c", "sleep 5"], Duration::from_millis(80), 64);
        assert_eq!(timed_out, None);
    }

    #[test]
    fn mesh_path_validators_reject_vs_supplement_blank_dash_oversized_and_reserved() {
        for ch in ['\u{FE0F}', '\u{E0100}', '\u{E01EF}'] {
            assert!(
                is_invisible_or_control(ch),
                "expected invisible rejection for U+{:04X}",
                ch as u32
            );
        }
        let oversized = format!("/tmp/{}.sock", "a".repeat(MAX_MESH_PATH_BYTES));
        for bad in [
            "",
            "   \t  ",
            "-sock",
            "  -sock",
            "a\u{E0100}.sock",
            oversized.as_str(),
            "CON",
            "NUL.sock",
            "COM0.sock",
            "LPT9.sock",
            "CONIN$.sock",
        ] {
            assert!(
                validate_tensor_sock_path(Path::new(bad)).is_err(),
                "expected tensor_sock rejection for {bad:?}"
            );
            assert!(
                validate_spec_sock_path(Path::new(bad)).is_err(),
                "expected spec_sock rejection for {bad:?}"
            );
        }
        assert!(validate_tensor_sock_path(Path::new("/tmp/tensor.sock")).is_ok());
        assert!(validate_spec_sock_path(Path::new("/tmp/spec.sock")).is_ok());
    }
}
