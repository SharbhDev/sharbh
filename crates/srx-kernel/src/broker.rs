//! Host resource lease broker and proactive inbox contracts.

use crate::{IdempotencyKey, IncidentAlert, KernelError, Sha256Digest, TaskId, WorkerId};
use serde::{Deserialize, Serialize};
pub use srx_proto::{LeaseOrigin, LeaseState, MemoryPressureSample, PressureLevel};
use uuid::Uuid;

const CRITICAL_AVAILABLE_BYTES: u64 = 1536 * 1024 * 1024;
const ELEVATED_AVAILABLE_BYTES: u64 = 3072 * 1024 * 1024;
const CRITICAL_PSI_BPS: u16 = 2500;
const ELEVATED_PSI_BPS: u16 = 500;

/// Classifies an OS memory-pressure sample into `Nominal`, `Elevated`, or `Critical`.
pub fn classify_pressure(sample: &MemoryPressureSample) -> PressureLevel {
    if sample.available_bytes < CRITICAL_AVAILABLE_BYTES
        || sample.psi_some_avg10_bps >= CRITICAL_PSI_BPS
    {
        PressureLevel::Critical
    } else if sample.available_bytes < ELEVATED_AVAILABLE_BYTES
        || sample.psi_some_avg10_bps >= ELEVATED_PSI_BPS
    {
        PressureLevel::Elevated
    } else {
        PressureLevel::Nominal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResourcePriority {
    BackgroundIo = 0,
    Batch = 1,
    Foreground = 2,
    Interactive = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceClass {
    CpuRssBytes,
    GpuVramBytes,
    CodecSlots,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequest {
    pub holder_id: WorkerId,
    pub task_id: Option<TaskId>,
    pub priority: ResourcePriority,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub ttl_ns: i64,
    pub parent_grant_id: Option<Uuid>,
    pub enqueued_ns: i64,
    pub pid: Option<u32>,
    pub single_gpu_cap: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrant {
    pub grant_id: Uuid,
    pub holder_id: WorkerId,
    pub effective_priority: ResourcePriority,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub parent_grant_id: Option<Uuid>,
    pub expires_ns: i64,
    pub soft_unload_sent_ns: Option<i64>,
    pub granted_ns: i64,
    pub pid: Option<u32>,
    pub state: LeaseState,
}

/// Outcome returned by [`ResourceLeaseBroker::request_slot_or_preempt`] (`design/mesh.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotDecision {
    Granted(ResourceGrant),
    Denied,
    PreemptRequired { victims: Vec<ResourceGrant> },
}

pub trait ResourceLeaseBroker: Send + Sync {
    fn request_slot(
        &self,
        req: &ResourceRequest,
        now_ns: i64,
    ) -> Result<Option<ResourceGrant>, KernelError>;
    /// Admits a lease tagged with `origin` or reports preemptible guest victims (`design/mesh.md`).
    fn request_slot_or_preempt(
        &self,
        req: &ResourceRequest,
        _origin: LeaseOrigin,
        now_ns: i64,
    ) -> Result<SlotDecision, KernelError> {
        Ok(match self.request_slot(req, now_ns)? {
            Some(grant) => SlotDecision::Granted(grant),
            None => SlotDecision::Denied,
        })
    }
    fn release_slot(&self, grant_id: Uuid, now_ns: i64) -> Result<(), KernelError>;
    fn update_pressure(
        &self,
        level: PressureLevel,
        now_ns: i64,
    ) -> Result<Vec<WorkerId>, KernelError>;
    fn reclaim_expired_donations(&self, now_ns: i64) -> Result<u64, KernelError>;
    fn promote_aged_batch(&self, now_ns: i64) -> Result<u64, KernelError>;
    fn list_active_grants(&self, now_ns: i64) -> Result<Vec<ResourceGrant>, KernelError>;
}

/// Deterministic lease holder ID for preemptible `UiEffects` (`Batch = 1`, `design/morph.md`).
pub const WORKER_ID_UI_EFFECTS: WorkerId =
    WorkerId(Uuid::from_bytes(srx_proto::WORKER_ID_UI_EFFECTS_BYTES));

/// Split UI lease class keeping core UX non-preemptible and effects strictly below `P-13` LLMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UiLeaseClass {
    UiCore,
    UiEffects,
}

impl UiLeaseClass {
    /// Returns the broker priority for this UI lease class.
    pub const fn priority(self) -> ResourcePriority {
        match self {
            Self::UiCore => ResourcePriority::Interactive,
            Self::UiEffects => ResourcePriority::Batch,
        }
    }

    /// Returns whether this UI lease class permits `30 s` aging promotion.
    pub const fn allow_age_promotion(self) -> bool {
        match self {
            Self::UiCore | Self::UiEffects => false,
        }
    }
}

/// Constructs a preemptible `UiEffects` lease request (`Batch = 1`, `single_gpu_cap = false`).
pub fn ui_effects_request(
    cpu_rss_bytes: u64,
    gpu_vram_bytes: u64,
    ttl_ns: i64,
    now_ns: i64,
    pid: Option<u32>,
) -> ResourceRequest {
    ResourceRequest {
        holder_id: WORKER_ID_UI_EFFECTS,
        task_id: None,
        priority: UiLeaseClass::UiEffects.priority(),
        cpu_rss_bytes,
        gpu_vram_bytes,
        codec_slots: 0,
        ttl_ns,
        parent_grant_id: None,
        enqueued_ns: now_ns,
        pid,
        single_gpu_cap: false,
    }
}

/// Idle RSS budget for unloaded plugins (`0 MiB`, `G-6`, `design/plugins.md` §8).
pub const PLUGIN_IDLE_RSS_BYTES: u64 = 0;
/// Default RSS ceiling for generic active plugins (`100 MiB`).
pub const PLUGIN_DEFAULT_MAX_RSS_BYTES: u64 = 100 * 1024 * 1024;
/// Default RSS ceiling for active stdio `MCP` plugin servers (`128 MiB`).
pub const PLUGIN_STDIO_MCP_MAX_RSS_BYTES: u64 = 128 * 1024 * 1024;
/// Aggregate active plugin RSS cap across all simultaneously loaded plugins (`512 MiB`).
pub const PLUGIN_AGGREGATE_MAX_RSS_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum disk cache budget per installed plugin (`100 MiB`).
pub const PLUGIN_CACHE_MAX_BYTES_PER_PLUGIN: u64 = 100 * 1024 * 1024;
/// Maximum total disk cache budget across all installed plugins (`1 GiB`).
pub const PLUGIN_CACHE_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
/// Lease priority matching Eviction Rank `0` (`BackgroundIo = 0`, evicted before `Batch`).
pub const PLUGIN_LEASE_PRIORITY: ResourcePriority = ResourcePriority::BackgroundIo;

/// Resource class for active plugin worker leases (`G-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PluginResourceKind {
    Generic,
    StdioMcp,
}

impl PluginResourceKind {
    /// Returns the per-plugin RSS ceiling in bytes for this plugin resource kind.
    pub const fn max_rss_bytes(self) -> u64 {
        match self {
            Self::Generic => PLUGIN_DEFAULT_MAX_RSS_BYTES,
            Self::StdioMcp => PLUGIN_STDIO_MCP_MAX_RSS_BYTES,
        }
    }
}

/// Builds a Rank-`0` (`BackgroundIo`) [`ResourceRequest`] bounded by per-plugin RSS limits.
pub fn plugin_lease_request(
    holder_id: WorkerId,
    kind: PluginResourceKind,
    requested_rss_bytes: u64,
    ttl_ns: i64,
    now_ns: i64,
    pid: Option<u32>,
) -> Result<ResourceRequest, KernelError> {
    if holder_id.0.is_nil() {
        return Err(KernelError::PolicyDenied(
            "plugin lease holder_id must not be nil".to_owned(),
        ));
    }
    if ttl_ns <= 0 || now_ns <= 0 {
        return Err(KernelError::PolicyDenied(
            "plugin lease ttl_ns and now_ns must be positive".to_owned(),
        ));
    }
    if now_ns.checked_add(ttl_ns).is_none() {
        return Err(KernelError::PolicyDenied(
            "plugin lease expiry timestamp overflows i64".to_owned(),
        ));
    }
    if pid == Some(0) {
        return Err(KernelError::PolicyDenied(
            "plugin lease pid must be non-zero".to_owned(),
        ));
    }
    let cap = kind.max_rss_bytes();
    if requested_rss_bytes > cap {
        return Err(KernelError::PolicyDenied(format!(
            "plugin requested_rss_bytes {requested_rss_bytes} exceeds cap {cap}"
        )));
    }
    Ok(ResourceRequest {
        holder_id,
        task_id: None,
        priority: PLUGIN_LEASE_PRIORITY,
        cpu_rss_bytes: requested_rss_bytes,
        gpu_vram_bytes: 0,
        codec_slots: 0,
        ttl_ns,
        parent_grant_id: None,
        enqueued_ns: now_ns,
        pid,
        single_gpu_cap: false,
    })
}

/// Validates that total active plugin RSS does not exceed [`PLUGIN_AGGREGATE_MAX_RSS_BYTES`].
pub fn validate_plugin_aggregate_rss(active_rss_bytes: &[u64]) -> Result<u64, KernelError> {
    let mut total = 0u64;
    for &rss in active_rss_bytes {
        total = total.saturating_add(rss);
    }
    if total > PLUGIN_AGGREGATE_MAX_RSS_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "aggregate plugin RSS {total} exceeds cap {PLUGIN_AGGREGATE_MAX_RSS_BYTES}"
        )));
    }
    Ok(total)
}

/// Validates per-plugin (`100 MiB`) and total (`1 GiB`) plugin disk cache budgets.
pub fn validate_plugin_cache_budget(
    plugin_bytes: u64,
    total_cache_bytes: u64,
) -> Result<(), KernelError> {
    if plugin_bytes > PLUGIN_CACHE_MAX_BYTES_PER_PLUGIN {
        return Err(KernelError::PolicyDenied(format!(
            "plugin cache size {plugin_bytes} exceeds per-plugin cap {PLUGIN_CACHE_MAX_BYTES_PER_PLUGIN}"
        )));
    }
    if total_cache_bytes > PLUGIN_CACHE_MAX_TOTAL_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "total plugin cache size {total_cache_bytes} exceeds cap {PLUGIN_CACHE_MAX_TOTAL_BYTES}"
        )));
    }
    if plugin_bytes > total_cache_bytes {
        return Err(KernelError::PolicyDenied(format!(
            "plugin cache size {plugin_bytes} exceeds total cache size {total_cache_bytes}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxSource {
    ScheduledBrief,
    Webhook,
    McpPush,
    VcsEvent,
    LocalTimer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxDisposition {
    Accepted,
    AwaitingApproval,
    Denied,
    Deduplicated,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxEvent {
    pub event_id: Uuid,
    pub idempotency_key: IdempotencyKey,
    pub source: InboxSource,
    pub sender_id: String,
    pub tainted_external: bool,
    pub payload_sha256: Sha256Digest,
    pub payload_ref: String,
    pub incident_alert: Option<IncidentAlert>,
    pub expires_ns: i64,
    pub received_ns: i64,
}

pub trait ProactiveInbox: Send + Sync {
    fn ingest(&self, event: &InboxEvent, now_ns: i64) -> Result<InboxDisposition, KernelError>;
    fn approve(
        &self,
        event_id: Uuid,
        operator_actor: &str,
        now_ns: i64,
    ) -> Result<TaskId, KernelError>;
    fn expire_stale(&self, now_ns: i64) -> Result<u64, KernelError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(available_mib: u64, psi_bps: u16) -> MemoryPressureSample {
        MemoryPressureSample {
            available_bytes: available_mib * 1024 * 1024,
            total_bytes: 16 * 1024 * 1024 * 1024,
            psi_some_avg10_bps: psi_bps,
            cgroup_current_bytes: None,
        }
    }

    #[test]
    fn pressure_threshold_classification() {
        assert_eq!(classify_pressure(&sample(3072, 0)), PressureLevel::Nominal);
        assert_eq!(
            classify_pressure(&sample(3072, 499)),
            PressureLevel::Nominal
        );
        assert_eq!(classify_pressure(&sample(3071, 0)), PressureLevel::Elevated);
        assert_eq!(
            classify_pressure(&sample(1536, 500)),
            PressureLevel::Elevated
        );
        assert_eq!(
            classify_pressure(&sample(1536, 2499)),
            PressureLevel::Elevated
        );
        assert_eq!(classify_pressure(&sample(1535, 0)), PressureLevel::Critical);
        assert_eq!(
            classify_pressure(&sample(8192, 2500)),
            PressureLevel::Critical
        );
    }

    #[test]
    fn plugin_lease_budgets_and_eviction_rank_enforced() -> Result<(), KernelError> {
        assert!(PLUGIN_LEASE_PRIORITY < ResourcePriority::Batch);
        assert_eq!(crate::PLUGIN_EVICTION_RANK, 0);
        assert_eq!(PLUGIN_IDLE_RSS_BYTES, 0);

        let holder = WorkerId(Uuid::from_u128(0xABCD));
        let generic = plugin_lease_request(
            holder,
            PluginResourceKind::Generic,
            PLUGIN_DEFAULT_MAX_RSS_BYTES,
            60_000_000_000,
            1_000_000_000,
            Some(42),
        )?;
        assert_eq!(generic.priority, ResourcePriority::BackgroundIo);
        assert_eq!(generic.gpu_vram_bytes, 0);
        assert_eq!(generic.codec_slots, 0);

        let mcp = plugin_lease_request(
            holder,
            PluginResourceKind::StdioMcp,
            PLUGIN_STDIO_MCP_MAX_RSS_BYTES,
            60_000_000_000,
            1_000_000_000,
            None,
        )?;
        assert_eq!(mcp.cpu_rss_bytes, PLUGIN_STDIO_MCP_MAX_RSS_BYTES);

        assert!(
            plugin_lease_request(
                holder,
                PluginResourceKind::Generic,
                PLUGIN_DEFAULT_MAX_RSS_BYTES + 1,
                60_000_000_000,
                1_000_000_000,
                None,
            )
            .is_err()
        );
        assert!(
            plugin_lease_request(
                holder,
                PluginResourceKind::StdioMcp,
                PLUGIN_STDIO_MCP_MAX_RSS_BYTES + 1,
                60_000_000_000,
                1_000_000_000,
                None,
            )
            .is_err()
        );

        assert_eq!(
            validate_plugin_aggregate_rss(&[256 * 1024 * 1024, 256 * 1024 * 1024])?,
            PLUGIN_AGGREGATE_MAX_RSS_BYTES
        );
        assert!(validate_plugin_aggregate_rss(&[300 * 1024 * 1024, 300 * 1024 * 1024]).is_err());

        validate_plugin_cache_budget(
            PLUGIN_CACHE_MAX_BYTES_PER_PLUGIN,
            PLUGIN_CACHE_MAX_TOTAL_BYTES,
        )?;
        assert!(validate_plugin_cache_budget(PLUGIN_CACHE_MAX_BYTES_PER_PLUGIN + 1, 1024).is_err());
        assert!(validate_plugin_cache_budget(1024, PLUGIN_CACHE_MAX_TOTAL_BYTES + 1).is_err());
        assert!(validate_plugin_cache_budget(2048, 1024).is_err());

        assert!(
            plugin_lease_request(
                WorkerId(Uuid::nil()),
                PluginResourceKind::Generic,
                1024,
                1_000,
                1_000,
                None,
            )
            .is_err()
        );
        assert!(
            plugin_lease_request(
                holder,
                PluginResourceKind::Generic,
                1024,
                i64::MAX,
                1_000,
                None,
            )
            .is_err()
        );
        assert!(
            plugin_lease_request(
                holder,
                PluginResourceKind::Generic,
                1024,
                1_000,
                1_000,
                Some(0),
            )
            .is_err()
        );
        Ok(())
    }
}
