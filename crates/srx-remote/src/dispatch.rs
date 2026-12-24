//! Federated `--on <server>` dispatch router (`FF-122`, `task_leases.target_host_id`).

use crate::{
    RemoteError, hex_encode, is_bidi_or_invisible, validate_cli_identifier, validate_short_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    CapacityProbeReq, CapacityProbeResp, DEFAULT_HEADROOM_HINT_TTL_MS, DEFAULT_MAX_MESH_RETRIES,
    DonorProfile, EgressTier, HeadroomHint, HoldReason, MAX_MESH_TRAILER_BYTES, MeshHopTrailer,
    MeshTrustTier, PipelineStagePlan, PressureLevel, SandboxTier, ToolchainCapabilityManifest,
};
use srx_store::CacheLedgerRecord;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Maximum federated remote hosts registered inside one router.
pub const MAX_FEDERATED_HOSTS: usize = 256;
/// Allowlisted authenticated transports for federated `--on <server>` dispatch.
pub const ALLOWED_FEDERATED_TRANSPORTS: &[&str] = &["ssh", "vsock", "iroh", "quic"];
/// Maximum paired peers probed per compute-mesh offload request (`design/mesh.md`).
pub const MAX_MESH_PROBE_PEERS: usize = 16;
/// Minimum donor RAM headroom required after admission (`1024 MiB`).
pub const MIN_DONOR_FREE_RAM_HEADROOM_MIB: u32 = 1024;
/// Default token-bucket probe rate limit per peer per second.
pub const DEFAULT_PROBE_RATE_PER_SEC: u32 = 10;
/// Default token-bucket reserve rate limit per peer per second.
pub const DEFAULT_RESERVE_RATE_PER_SEC: u32 = 4;
/// Maximum distinct peers tracked simultaneously inside [`PeerRateLimiter`].
pub const MAX_RATE_LIMIT_PEERS: usize = 1_024;
/// Maximum distinct peers tracked simultaneously inside [`MeshRetryTracker`].
pub const MAX_RETRY_TRACKED_PEERS: usize = 1_024;
/// Ownership marker written to `cache_ledger.owner_marker` for compute-mesh caches.
pub const MESH_CACHE_OWNER_MARKER: &str = "srx-compute-v1";
/// Default per-target remote cache quota (`16 GiB`).
pub const DEFAULT_MESH_CACHE_QUOTA_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// High-water LRU eviction threshold percentage (`90%`).
pub const MESH_CACHE_EVICT_HIGH_WATER_PCT: u64 = 90;

/// Registered remote host eligible for federated `--on <server>` task dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedHostSpec {
    pub host_id: String,
    pub transport: String,
    pub healthy: bool,
    pub egress_required: EgressTier,
}

/// Deterministic lease routing record binding a task dispatch to `target_host_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedLeaseAssignment {
    pub lease_id: Uuid,
    pub task_id: Uuid,
    pub target_host_id: String,
    pub assigned_ns: i64,
}

/// Routes `--on <server>` task dispatches strictly across healthy, egress-permitted hosts.
#[derive(Default, Debug, Clone)]
pub struct FederatedDispatchRouter {
    hosts: BTreeMap<String, FederatedHostSpec>,
}

impl FederatedDispatchRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates one federated remote host definition.
    pub fn register_host(&mut self, host: FederatedHostSpec) -> Result<(), RemoteError> {
        validate_cli_identifier("host_id", &host.host_id, 128)?;
        validate_short_id("transport", &host.transport, 32)?;
        if !ALLOWED_FEDERATED_TRANSPORTS.contains(&host.transport.as_str()) {
            return Err(RemoteError::InvalidInput(format!(
                "disallowed federated transport '{}'",
                host.transport
            )));
        }
        if !self.hosts.contains_key(&host.host_id) && self.hosts.len() >= MAX_FEDERATED_HOSTS {
            return Err(RemoteError::InvalidInput(format!(
                "federated host limit ({MAX_FEDERATED_HOSTS}) reached"
            )));
        }
        self.hosts.insert(host.host_id.clone(), host);
        Ok(())
    }

    /// Resolves and validates `--on <target_host_id>` under the active `host_egress` tier.
    pub fn route_dispatch(
        &self,
        task_id: Uuid,
        target_host_id: &str,
        host_egress: EgressTier,
        now_ns: i64,
    ) -> Result<FederatedLeaseAssignment, RemoteError> {
        validate_cli_identifier("target_host_id", target_host_id, 128)?;
        if host_egress == EgressTier::AirgapLocal {
            return Err(RemoteError::AirgapBlocked(format!(
                "remote dispatch '--on {target_host_id}' blocked in AirgapLocal"
            )));
        }
        let Some(host) = self.hosts.get(target_host_id) else {
            return Err(RemoteError::HostNotFound(target_host_id.to_owned()));
        };
        if !host.healthy {
            return Err(RemoteError::HostNotFound(format!(
                "host '{target_host_id}' is unhealthy"
            )));
        }
        if host_egress < host.egress_required {
            return Err(RemoteError::AirgapBlocked(format!(
                "host '{target_host_id}' requires egress {:?}",
                host.egress_required
            )));
        }
        Ok(FederatedLeaseAssignment {
            lease_id: Uuid::now_v7(),
            task_id,
            target_host_id: host.host_id.clone(),
            assigned_ns: now_ns,
        })
    }

    /// Deduplicates, sorts deterministically, and caps paired peer IDs at [`MAX_MESH_PROBE_PEERS`].
    pub fn select_mesh_probe_peers(&self, peer_ids: &[String]) -> Vec<String> {
        let mut unique = BTreeSet::new();
        for id in peer_ids {
            if validate_cli_identifier("peer_id", id, 128).is_ok() {
                unique.insert(id.clone());
            }
        }
        unique.into_iter().take(MAX_MESH_PROBE_PEERS).collect()
    }

    /// Filters and ranks probed donor candidates for one mesh offload request.
    #[allow(clippy::too_many_arguments)]
    pub fn rank_mesh_candidates(
        &self,
        req: &CapacityProbeReq,
        candidates: &[PeerProbeCandidate],
        requester_toolchain: Option<&ToolchainCapabilityManifest>,
        requested_cpu_bytes: u64,
        requested_vram_mib: u32,
        timeout_ms: u32,
    ) -> Result<Vec<PeerProbeCandidate>, RemoteError> {
        let mut eligible = Vec::new();
        let mut saw_cooldown = false;
        let mut saw_platform_mismatch = false;

        for cand in candidates {
            if validate_cli_identifier("peer_id", &cand.peer_id, 128).is_err() {
                continue;
            }
            if cand.rtt_ms > timeout_ms {
                continue;
            }
            if cand.probe_resp.donor_profile == DonorProfile::Off {
                continue;
            }
            if cand.probe_resp.cooldown_remaining_ms > 0 {
                saw_cooldown = true;
                continue;
            }
            if check_donor_ram_prefilter(cand.probe_resp.free_ram_mib, requested_cpu_bytes).is_err()
            {
                continue;
            }
            if req.want_infer && cand.probe_resp.free_vram_mib < requested_vram_mib {
                continue;
            }
            if req.want_compute
                && let Some(req_tc) = requester_toolchain
            {
                match cand.toolchain.as_ref() {
                    Some(donor_tc) => {
                        if verify_toolchain_parity(req_tc, donor_tc).is_err() {
                            saw_platform_mismatch = true;
                            continue;
                        }
                    }
                    None => {
                        saw_platform_mismatch = true;
                        continue;
                    }
                }
            }
            eligible.push(cand.clone());
        }

        if eligible.is_empty() {
            let reason = if saw_platform_mismatch && !saw_cooldown {
                HoldReason::PlatformUnavailable
            } else if saw_cooldown && !saw_platform_mismatch {
                HoldReason::DonorCooldown
            } else {
                HoldReason::PoolSaturated
            };
            return Err(RemoteError::Hold {
                reason,
                detail: "no eligible mesh donor peer satisfied probe constraints".to_owned(),
            });
        }

        let prefer_prefix = req.prefix_hash.is_some();
        eligible.sort_by(|a, b| {
            let a_prefix = !(prefer_prefix && a.probe_resp.prefix_warm);
            let b_prefix = !(prefer_prefix && b.probe_resp.prefix_warm);
            a_prefix
                .cmp(&b_prefix)
                .then_with(|| trust_tier_rank(a.trust_tier).cmp(&trust_tier_rank(b.trust_tier)))
                .then_with(|| {
                    pressure_rank(a.probe_resp.pressure_level)
                        .cmp(&pressure_rank(b.probe_resp.pressure_level))
                })
                .then_with(|| {
                    if req.want_infer {
                        b.probe_resp.free_vram_mib.cmp(&a.probe_resp.free_vram_mib)
                    } else {
                        b.probe_resp.free_ram_mib.cmp(&a.probe_resp.free_ram_mib)
                    }
                })
                .then_with(|| b.last_used_ns.cmp(&a.last_used_ns))
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });

        let mut seen_peers = BTreeSet::new();
        eligible.retain(|cand| seen_peers.insert(cand.peer_id.clone()));

        Ok(eligible)
    }
}

const fn trust_tier_rank(tier: MeshTrustTier) -> u8 {
    match tier {
        MeshTrustTier::PersonalFleet => 0,
        MeshTrustTier::TeamPeer => 1,
    }
}

const fn pressure_rank(level: PressureLevel) -> u8 {
    match level {
        PressureLevel::Nominal => 0,
        PressureLevel::Elevated => 1,
        PressureLevel::Critical => 2,
    }
}

/// Candidate donor reply evaluated by [`FederatedDispatchRouter::rank_mesh_candidates`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerProbeCandidate {
    pub peer_id: String,
    pub probe_resp: CapacityProbeResp,
    pub toolchain: Option<ToolchainCapabilityManifest>,
    pub trust_tier: MeshTrustTier,
    pub rtt_ms: u32,
    pub last_used_ns: i64,
}

/// Enforces OS, architecture, and target parity before compute offload (`CMP-02`).
pub fn verify_toolchain_parity(
    requester: &ToolchainCapabilityManifest,
    donor: &ToolchainCapabilityManifest,
) -> Result<(), RemoteError> {
    if requester.os != donor.os || requester.arch != donor.arch {
        return Err(RemoteError::Hold {
            reason: HoldReason::PlatformUnavailable,
            detail: format!(
                "toolchain OS/arch mismatch: requester {}/{} vs donor {}/{}",
                requester.os, requester.arch, donor.os, donor.arch
            ),
        });
    }
    let has_target = donor.target_triple == requester.target_triple
        || donor
            .installed_targets
            .iter()
            .any(|t| t == &requester.target_triple);
    if !has_target {
        return Err(RemoteError::Hold {
            reason: HoldReason::PlatformUnavailable,
            detail: format!(
                "donor missing required target triple '{}'",
                requester.target_triple
            ),
        });
    }
    Ok(())
}

/// Rejects admissions leaving fewer than [`MIN_DONOR_FREE_RAM_HEADROOM_MIB`] free on the donor.
pub fn check_donor_ram_prefilter(
    free_ram_mib: u32,
    requested_cpu_bytes: u64,
) -> Result<(), RemoteError> {
    let req_mib_u64 = requested_cpu_bytes.div_ceil(1024 * 1024);
    let req_mib = u32::try_from(req_mib_u64).unwrap_or(u32::MAX);
    let remaining = free_ram_mib.saturating_sub(req_mib);
    if remaining < MIN_DONOR_FREE_RAM_HEADROOM_MIB {
        return Err(RemoteError::Hold {
            reason: HoldReason::PoolSaturated,
            detail: format!(
                "donor free RAM {free_ram_mib} MiB minus {req_mib} MiB leaves {remaining} MiB < {MIN_DONOR_FREE_RAM_HEADROOM_MIB} MiB"
            ),
        });
    }
    Ok(())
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

/// Per-peer token-bucket rate limiter protecting donor SQLite admission from request floods.
#[derive(Debug, Clone)]
pub struct PeerRateLimiter {
    probe_rate: u32,
    reserve_rate: u32,
    probes: BTreeMap<String, TokenBucket>,
    reserves: BTreeMap<String, TokenBucket>,
}

impl Default for PeerRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_PROBE_RATE_PER_SEC, DEFAULT_RESERVE_RATE_PER_SEC)
    }
}

impl PeerRateLimiter {
    /// Creates a limiter allowing `probe_rate` probes/s and `reserve_rate` reserves/s per peer.
    pub fn new(probe_rate: u32, reserve_rate: u32) -> Self {
        Self {
            probe_rate,
            reserve_rate,
            probes: BTreeMap::new(),
            reserves: BTreeMap::new(),
        }
    }

    fn acquire_bucket<'a>(
        map: &'a mut BTreeMap<String, TokenBucket>,
        peer_id: &str,
        rate: u32,
        now_ms: u64,
        kind: &str,
    ) -> Result<&'a mut TokenBucket, RemoteError> {
        validate_cli_identifier("peer_id", peer_id, 128)?;
        if !map.contains_key(peer_id) && map.len() >= MAX_RATE_LIMIT_PEERS {
            let idle_victim = map
                .iter()
                .filter(|(_, bucket)| bucket.is_idle_full(now_ms))
                .min_by_key(|(k, bucket)| (bucket.last_ms, k.as_str()))
                .map(|(k, _)| k.clone());
            if let Some(victim) = idle_victim {
                map.remove(&victim);
            } else {
                return Err(RemoteError::Hold {
                    reason: HoldReason::QuotaExhausted,
                    detail: format!(
                        "{kind} rate limiter table saturated ({MAX_RATE_LIMIT_PEERS} active peers)"
                    ),
                });
            }
        }
        Ok(map
            .entry(peer_id.to_owned())
            .or_insert_with(|| TokenBucket::new(rate, now_ms)))
    }

    /// Checks and consumes one probe token for `peer_id` at `now_ms`.
    pub fn check_probe(&mut self, peer_id: &str, now_ms: u64) -> Result<(), RemoteError> {
        let bucket =
            Self::acquire_bucket(&mut self.probes, peer_id, self.probe_rate, now_ms, "probe")?;
        if bucket.try_consume_one(now_ms) {
            Ok(())
        } else {
            Err(RemoteError::Hold {
                reason: HoldReason::QuotaExhausted,
                detail: format!(
                    "probe rate limit ({}/s) exceeded for '{peer_id}'",
                    self.probe_rate
                ),
            })
        }
    }

    /// Checks and consumes one reserve token for `peer_id` at `now_ms`.
    pub fn check_reserve(&mut self, peer_id: &str, now_ms: u64) -> Result<(), RemoteError> {
        let bucket = Self::acquire_bucket(
            &mut self.reserves,
            peer_id,
            self.reserve_rate,
            now_ms,
            "reserve",
        )?;
        if bucket.try_consume_one(now_ms) {
            Ok(())
        } else {
            Err(RemoteError::Hold {
                reason: HoldReason::QuotaExhausted,
                detail: format!(
                    "reserve rate limit ({}/s) exceeded for '{peer_id}'",
                    self.reserve_rate
                ),
            })
        }
    }
}

/// Computes the canonical `cache_ledger` key `sha256(peer_pubkey || 0x00 || repo_id || 0x00 || toolchain_hash)`.
pub fn compute_mesh_cache_key(
    peer_pubkey: &[u8; 32],
    repo_id: &str,
    toolchain_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(peer_pubkey);
    hasher.update([0x00]);
    hasher.update(repo_id.as_bytes());
    hasher.update([0x00]);
    hasher.update(toolchain_hash.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    hex_encode(&digest)
}

/// Selects oldest `srx-compute-v1` cache keys to evict when total bytes exceed `90%` of `quota_bytes`.
pub fn plan_mesh_cache_lru_eviction(
    entries: &[CacheLedgerRecord],
    quota_bytes: u64,
) -> Vec<String> {
    let high_water =
        ((u128::from(quota_bytes) * u128::from(MESH_CACHE_EVICT_HIGH_WATER_PCT)) / 100) as u64;
    let mut owned: Vec<&CacheLedgerRecord> = entries
        .iter()
        .filter(|e| e.owner_marker == MESH_CACHE_OWNER_MARKER)
        .collect();
    let mut total: u64 = owned
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.bytes));
    if total <= high_water {
        return Vec::new();
    }
    owned.sort_by(|a, b| {
        a.last_used_ns
            .cmp(&b.last_used_ns)
            .then_with(|| a.cache_key.cmp(&b.cache_key))
    });
    let mut evict = Vec::new();
    for rec in owned {
        if total <= high_water {
            break;
        }
        evict.push(rec.cache_key.clone());
        total = total.saturating_sub(rec.bytes);
    }
    evict
}

/// Pure two-phase Cargo build plan executed by `srxd` inside `Tier2OsSandbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CargoOffloadPlan {
    pub phase1_fetch_args: Vec<String>,
    pub phase2_offline_args: Vec<String>,
    pub isolated_target_dir: String,
    pub sandbox_tier: SandboxTier,
    pub clear_ambient_secrets: bool,
}

impl CargoOffloadPlan {
    /// Builds a two-phase offline Cargo offload descriptor (`cargo fetch --locked`, then `--offline`).
    pub fn new(mut build_args: Vec<String>, isolated_target_dir: String) -> Self {
        let sep = build_args.iter().position(|a| a == "--");
        let cargo_slice = match sep {
            Some(idx) => &build_args[..idx],
            None => build_args.as_slice(),
        };
        if !cargo_slice.iter().any(|a| a == "--offline") {
            match sep {
                Some(idx) => build_args.insert(idx, "--offline".to_owned()),
                None => build_args.push("--offline".to_owned()),
            }
        }
        Self {
            phase1_fetch_args: vec!["fetch".to_owned(), "--locked".to_owned()],
            phase2_offline_args: build_args,
            isolated_target_dir,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            clear_ambient_secrets: true,
        }
    }

    /// Validates sandbox tier, secret clearing, offline execution, and forbidden Cargo flags.
    pub fn validate(&self) -> Result<(), RemoteError> {
        if self.sandbox_tier != SandboxTier::Tier2OsSandbox {
            return Err(RemoteError::InvalidInput(
                "CargoOffloadPlan requires Tier2OsSandbox".to_owned(),
            ));
        }
        if !self.clear_ambient_secrets {
            return Err(RemoteError::InvalidInput(
                "CargoOffloadPlan must clear ambient secrets".to_owned(),
            ));
        }
        if self.phase1_fetch_args != ["fetch", "--locked"] {
            return Err(RemoteError::InvalidInput(
                "phase1_fetch_args must be ['fetch', '--locked']".to_owned(),
            ));
        }
        let cargo_args = match self.phase2_offline_args.iter().position(|a| a == "--") {
            Some(idx) => &self.phase2_offline_args[..idx],
            None => self.phase2_offline_args.as_slice(),
        };
        if cargo_args.is_empty() || !cargo_args.iter().any(|a| a == "--offline") {
            return Err(RemoteError::InvalidInput(
                "phase2_offline_args must contain '--offline' before '--'".to_owned(),
            ));
        }
        if cargo_args[0].starts_with('+') {
            return Err(RemoteError::InvalidInput(format!(
                "forbidden Cargo toolchain override '{}'",
                cargo_args[0]
            )));
        }
        for arg in &self.phase2_offline_args {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| c.is_control() || is_bidi_or_invisible(c))
            {
                return Err(RemoteError::InvalidInput(
                    "phase2_offline_args contains empty, control, or BiDi characters".to_owned(),
                ));
            }
        }
        for arg in cargo_args {
            if arg == "--config"
                || arg.starts_with("--config=")
                || arg == "-Z"
                || arg.starts_with("-Z")
                || arg == "--target-dir"
                || arg.starts_with("--target-dir=")
                || arg == "--manifest-path"
                || arg.starts_with("--manifest-path=")
                || arg == "-C"
                || arg.starts_with("-C")
                || arg == "--directory"
                || arg.starts_with("--directory=")
            {
                return Err(RemoteError::InvalidInput(format!(
                    "forbidden Cargo offload flag '{arg}'"
                )));
            }
        }
        if self.isolated_target_dir.is_empty()
            || self.isolated_target_dir.len() > 4_096
            || self.isolated_target_dir.starts_with('-')
            || self.isolated_target_dir.contains("..")
            || self
                .isolated_target_dir
                .chars()
                .any(|c| c == '\0' || c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(RemoteError::InvalidInput(
                "invalid isolated_target_dir in CargoOffloadPlan".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Scrubbed `TeamPeer` `ModelIntent::Verify` payload derived strictly from clean committed `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamVerifyPayload {
    pub scrubbed_prompt: String,
    pub scrubbed_diff: String,
}

/// Enforces clean committed `HEAD` and linear-time secret blocking for `TeamPeer` `Verify`.
pub fn prepare_team_verify_payload(
    dirty_roots: &[String],
    prompt: &str,
    diff_from_head: &str,
) -> Result<TeamVerifyPayload, RemoteError> {
    if !dirty_roots.is_empty() {
        return Err(RemoteError::Hold {
            reason: HoldReason::DirtyWorktree,
            detail: format!(
                "dirty roots block TeamPeer verify: {}",
                dirty_roots.join(", ")
            ),
        });
    }
    let matcher = LinearSecretMatcher::new();
    if let ScrubStatus::SecretFound { match_count } = matcher.scan(prompt.as_bytes()) {
        return Err(RemoteError::SecretRejected(format!(
            "prompt contains {match_count} secret match(es)"
        )));
    }
    if let ScrubStatus::SecretFound { match_count } = matcher.scan(diff_from_head.as_bytes()) {
        return Err(RemoteError::SecretRejected(format!(
            "HEAD diff contains {match_count} secret match(es)"
        )));
    }
    Ok(TeamVerifyPayload {
        scrubbed_prompt: prompt.to_owned(),
        scrubbed_diff: diff_from_head.to_owned(),
    })
}

/// Requester-side per-peer retry tracker enforcing `max_mesh_retries` (default `2`).
#[derive(Debug, Clone)]
pub struct MeshRetryTracker {
    max_retries: u8,
    failures: BTreeMap<String, u8>,
}

impl Default for MeshRetryTracker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MESH_RETRIES)
    }
}

impl MeshRetryTracker {
    /// Creates a tracker allowing up to `max_retries` retries per peer.
    pub fn new(max_retries: u8) -> Self {
        Self {
            max_retries,
            failures: BTreeMap::new(),
        }
    }

    /// Returns whether `peer_id` still has remaining retry budget.
    pub fn can_try(&self, peer_id: &str) -> bool {
        if validate_cli_identifier("peer_id", peer_id, 128).is_err() {
            return false;
        }
        if !self.failures.contains_key(peer_id) && self.failures.len() >= MAX_RETRY_TRACKED_PEERS {
            return false;
        }
        self.failures.get(peer_id).copied().unwrap_or(0) < self.max_retries
    }

    /// Records one failure for `peer_id` and returns `true` if another attempt is allowed.
    pub fn record_failure(&mut self, peer_id: &str) -> bool {
        if validate_cli_identifier("peer_id", peer_id, 128).is_err() {
            return false;
        }
        if !self.failures.contains_key(peer_id) && self.failures.len() >= MAX_RETRY_TRACKED_PEERS {
            return false;
        }
        let count = self.failures.entry(peer_id.to_owned()).or_insert(0);
        *count = count.saturating_add(1);
        *count < self.max_retries
    }
}

fn validate_hop_field(label: &str, value: &str, allow_empty: bool) -> Result<(), RemoteError> {
    if !allow_empty && value.is_empty() {
        return Err(RemoteError::InvalidInput(format!(
            "MeshHopTrailer {label} must not be empty"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(RemoteError::InvalidInput(format!(
            "MeshHopTrailer {label} contains control or BiDi characters"
        )));
    }
    Ok(())
}

/// Serializes one [`MeshHopTrailer`] as compact JSON strictly capped at `256` bytes.
pub fn encode_hop_trailer(trailer: &MeshHopTrailer) -> Result<Vec<u8>, RemoteError> {
    validate_hop_field("peer_short_id", &trailer.peer_short_id, false)?;
    validate_hop_field("transport_path", &trailer.transport_path, false)?;
    validate_hop_field("active_device", &trailer.active_device, true)?;
    validate_hop_field("grammar_mode", &trailer.grammar_mode, true)?;
    let encoded = serde_json::to_vec(trailer)
        .map_err(|e| RemoteError::InvalidInput(format!("encode MeshHopTrailer: {e}")))?;
    if encoded.len() > MAX_MESH_TRAILER_BYTES {
        return Err(RemoteError::InvalidInput(format!(
            "MeshHopTrailer size {} exceeds cap {MAX_MESH_TRAILER_BYTES} bytes",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Upper bound on cached [`HeadroomHint`] freshness TTL (`60 s`).
pub const MAX_HEADROOM_HINT_TTL_MS: u64 = 60_000;

/// Bounded TTL cache of compact `24`-byte [`HeadroomHint`] probe entries (`ADR-0022`).
#[derive(Debug, Clone)]
pub struct HeadroomHintCache {
    entries: BTreeMap<[u8; 4], HeadroomHint>,
    ttl_ms: u64,
}

impl Default for HeadroomHintCache {
    fn default() -> Self {
        Self::new(DEFAULT_HEADROOM_HINT_TTL_MS)
    }
}

impl HeadroomHintCache {
    /// Creates a hint cache whose TTL is clamped to `1..=MAX_HEADROOM_HINT_TTL_MS`.
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            entries: BTreeMap::new(),
            ttl_ms: ttl_ms.clamp(1, MAX_HEADROOM_HINT_TTL_MS),
        }
    }

    /// Returns the number of cached peer hints.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the cache contains zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records a hint, ignoring zero or stale out-of-order timestamps and evicting oldest when full.
    pub fn record(&mut self, hint: HeadroomHint) {
        if hint.observed_unix_ms == 0 {
            return;
        }
        if let Some(existing) = self.entries.get(&hint.peer_short_id)
            && existing.observed_unix_ms > hint.observed_unix_ms
        {
            return;
        }
        if !self.entries.contains_key(&hint.peer_short_id)
            && self.entries.len() >= MAX_MESH_PROBE_PEERS
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(k, v)| (v.observed_unix_ms, **k))
                .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(hint.peer_short_id, hint);
    }

    /// Records a hint only when `now_unix_ms > 0`, `hint.observed_unix_ms > 0`, and fresh.
    pub fn record_at(&mut self, hint: HeadroomHint, now_unix_ms: u64) -> bool {
        if now_unix_ms == 0
            || hint.observed_unix_ms == 0
            || !hint.is_fresh(now_unix_ms, self.ttl_ms)
        {
            return false;
        }
        if let Some(existing) = self.entries.get(&hint.peer_short_id)
            && existing.observed_unix_ms > hint.observed_unix_ms
        {
            return false;
        }
        self.record(hint);
        true
    }

    /// Decodes a `24`-byte binary wire hint and inserts it if valid.
    pub fn record_wire(&mut self, bytes: &[u8]) -> bool {
        let Some(hint) = HeadroomHint::decode_slice(bytes) else {
            return false;
        };
        if hint.observed_unix_ms == 0 {
            return false;
        }
        self.record(hint);
        true
    }

    /// Decodes a `24`-byte binary wire hint and inserts it only if fresh at `now_unix_ms`.
    pub fn record_wire_at(&mut self, bytes: &[u8], now_unix_ms: u64) -> bool {
        let Some(hint) = HeadroomHint::decode_slice(bytes) else {
            return false;
        };
        self.record_at(hint, now_unix_ms)
    }

    /// Drops expired or future-skewed entries relative to `now_unix_ms` and returns removed count.
    pub fn prune_expired(&mut self, now_unix_ms: u64) -> usize {
        let before = self.entries.len();
        let ttl = self.ttl_ms;
        self.entries.retain(|_, h| h.is_fresh(now_unix_ms, ttl));
        before.saturating_sub(self.entries.len())
    }

    /// Returns fresh eligible hints meeting headroom floors, deterministically ranked.
    pub fn eligible_peers_ranked(
        &mut self,
        now_unix_ms: u64,
        min_ram_mib: u32,
        min_vram_mib: u32,
        prefix_hash: Option<[u8; 32]>,
    ) -> Vec<HeadroomHint> {
        let _ = self.prune_expired(now_unix_ms);
        let prefix_word = prefix_hash.map(|p| u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
        let mut eligible: Vec<HeadroomHint> = self
            .entries
            .values()
            .copied()
            .filter(|h| {
                h.is_eligible() && h.free_ram_mib >= min_ram_mib && h.free_vram_mib >= min_vram_mib
            })
            .collect();
        eligible.sort_by(|a, b| {
            let a_ded = matches!(a.donor_profile, DonorProfile::Dedicated);
            let b_ded = matches!(b.donor_profile, DonorProfile::Dedicated);
            b_ded
                .cmp(&a_ded)
                .then_with(|| b.free_vram_mib.cmp(&a.free_vram_mib))
                .then_with(|| b.free_ram_mib.cmp(&a.free_ram_mib))
                .then_with(|| match prefix_word {
                    Some(word) => {
                        let a_dist = u32::from_le_bytes(a.peer_short_id) ^ word;
                        let b_dist = u32::from_le_bytes(b.peer_short_id) ^ word;
                        a_dist.cmp(&b_dist)
                    }
                    None => std::cmp::Ordering::Equal,
                })
                .then_with(|| a.peer_short_id.cmp(&b.peer_short_id))
        });
        eligible
    }
}

/// Hard upper bound on stages allowed inside one Phase 2 pipeline gang lease.
pub const MAX_GANG_STAGES: usize = 16;

/// Default tentative-hold TTL in milliseconds for atomic Phase 2 gang admission (`2 s`).
pub const DEFAULT_TENTATIVE_HOLD_TTL_MS: u64 = 2_000;

const MAX_TENTATIVE_HOLD_TTL_MS: u64 = 30_000;

/// State machine for a two-phase `TentativeHold` pipeline gang lease (`ADR-0022`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GangLeaseState {
    Pending,
    Committed,
    Aborted { reason: HoldReason },
}

/// Reservation slot tracked for one stage inside [`PipelineGangCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageHoldSlot {
    pub stage_index: u16,
    pub peer_id: String,
    pub lease_id: [u8; 16],
    pub granted: bool,
    pub expires_at_ms: u64,
}

/// Two-phase `TentativeHold` coordinator guaranteeing all-or-nothing gang admission.
#[derive(Debug, Clone)]
pub struct PipelineGangCoordinator {
    gang_id: [u8; 16],
    created_at_ms: u64,
    state: GangLeaseState,
    slots: Vec<StageHoldSlot>,
}

impl PipelineGangCoordinator {
    /// Validates contiguous stage plans and creates `Pending` hold slots for each stage.
    pub fn begin_tentative_hold(
        gang_id: [u8; 16],
        plans: &[PipelineStagePlan],
        peers: &[String],
        lease_ids: &[[u8; 16]],
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Self, HoldReason> {
        if gang_id == [0u8; 16]
            || now_ms == 0
            || plans.is_empty()
            || plans.len() > MAX_GANG_STAGES
            || plans.len() != peers.len()
            || plans.len() != lease_ids.len()
            || ttl_ms == 0
            || ttl_ms > MAX_TENTATIVE_HOLD_TTL_MS
        {
            return Err(HoldReason::PolicyDenied);
        }
        let stage_count = u16::try_from(plans.len()).map_err(|_| HoldReason::PolicyDenied)?;
        let expires_at_ms = now_ms.checked_add(ttl_ms).ok_or(HoldReason::PolicyDenied)?;
        let mut seen_peers = BTreeSet::new();
        let mut seen_leases = BTreeSet::new();
        let mut expected_start = 0u16;
        let mut slots = Vec::with_capacity(plans.len());

        for (idx, ((plan, peer), lease_id)) in plans
            .iter()
            .zip(peers.iter())
            .zip(lease_ids.iter())
            .enumerate()
        {
            let idx_u16 = u16::try_from(idx).map_err(|_| HoldReason::PolicyDenied)?;
            let expect_embedding = idx == 0;
            let expect_lm_head = idx + 1 == plans.len();
            if plan.stage_index != idx_u16
                || plan.stage_count != stage_count
                || plan.start_layer >= plan.end_layer
                || plan.start_layer != expected_start
                || plan.owns_embedding != expect_embedding
                || plan.owns_lm_head != expect_lm_head
                || validate_cli_identifier("peer_id", peer, 128).is_err()
                || !seen_peers.insert(peer.as_str())
                || *lease_id == [0u8; 16]
                || !seen_leases.insert(*lease_id)
            {
                return Err(HoldReason::PolicyDenied);
            }
            expected_start = plan.end_layer;
            slots.push(StageHoldSlot {
                stage_index: plan.stage_index,
                peer_id: peer.clone(),
                lease_id: *lease_id,
                granted: false,
                expires_at_ms,
            });
        }

        Ok(Self {
            gang_id,
            created_at_ms: now_ms,
            state: GangLeaseState::Pending,
            slots,
        })
    }

    /// Returns the gang lease identifier.
    pub fn gang_id(&self) -> [u8; 16] {
        self.gang_id
    }

    /// Returns the current state machine value.
    pub fn state(&self) -> GangLeaseState {
        self.state
    }

    /// Returns all stage hold slots.
    pub fn slots(&self) -> &[StageHoldSlot] {
        &self.slots
    }

    /// Applies one donor stage reply and transitions to `Committed` or `Aborted`.
    pub fn record_stage_reply(
        &mut self,
        stage_index: u16,
        granted: bool,
        hold_reason: Option<HoldReason>,
        now_ms: u64,
    ) -> GangLeaseState {
        if !matches!(self.state, GangLeaseState::Pending) {
            return self.state;
        }
        if now_ms < self.created_at_ms {
            self.state = GangLeaseState::Aborted {
                reason: HoldReason::PolicyDenied,
            };
            return self.state;
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.stage_index == stage_index) else {
            self.state = GangLeaseState::Aborted {
                reason: HoldReason::PolicyDenied,
            };
            return self.state;
        };
        if now_ms > slot.expires_at_ms {
            self.state = GangLeaseState::Aborted {
                reason: HoldReason::PoolSaturated,
            };
            return self.state;
        }
        if !granted {
            self.state = GangLeaseState::Aborted {
                reason: hold_reason.unwrap_or(HoldReason::PoolSaturated),
            };
            return self.state;
        }
        slot.granted = true;
        if self
            .slots
            .iter()
            .all(|s| s.granted && now_ms <= s.expires_at_ms)
        {
            self.state = GangLeaseState::Committed;
        }
        self.state
    }

    /// Checks whether any pending slot expired relative to `now_ms`.
    pub fn check_expiry(&mut self, now_ms: u64) -> GangLeaseState {
        if matches!(self.state, GangLeaseState::Pending)
            && self.slots.iter().any(|s| now_ms > s.expires_at_ms)
        {
            self.state = GangLeaseState::Aborted {
                reason: HoldReason::PoolSaturated,
            };
        }
        self.state
    }

    /// Lists granted `(peer_id, lease_id)` pairs that must be cancelled after abort.
    pub fn peers_to_cancel(&self) -> Vec<(String, [u8; 16])> {
        if !matches!(self.state, GangLeaseState::Aborted { .. }) {
            return Vec::new();
        }
        self.slots
            .iter()
            .filter(|s| s.granted)
            .map(|s| (s.peer_id.clone(), s.lease_id))
            .collect()
    }
}

#[cfg(test)]
mod cargo_offload_hardening_tests {
    use super::*;

    #[test]
    fn cargo_offload_rejects_post_separator_offline_manifest_escape_and_flag_target_dir() {
        let mut plan = CargoOffloadPlan::new(
            vec!["test".to_owned(), "--".to_owned(), "--nocapture".to_owned()],
            "/tmp/srx-target".to_owned(),
        );
        assert_eq!(
            plan.phase2_offline_args,
            vec!["test", "--offline", "--", "--nocapture"]
        );
        assert!(plan.validate().is_ok());

        plan.phase2_offline_args = vec!["test".to_owned(), "--".to_owned(), "--offline".to_owned()];
        assert!(plan.validate().is_err());

        for bad_args in [
            vec!["+nightly", "test", "--offline"],
            vec!["test", "--offline", "--manifest-path=/etc/Cargo.toml"],
            vec!["test", "--offline", "--manifest-path", "/etc/Cargo.toml"],
            vec!["-C", "/etc", "test", "--offline"],
            vec!["test", "--offline", "--directory=/etc"],
        ] {
            let mut bad = CargoOffloadPlan::new(vec!["test".to_owned()], "/tmp/srx".to_owned());
            bad.phase2_offline_args = bad_args.into_iter().map(str::to_owned).collect();
            assert!(bad.validate().is_err());
        }

        let bad_dir = CargoOffloadPlan::new(vec!["test".to_owned()], "--evil".to_owned());
        assert!(bad_dir.validate().is_err());
    }
}
