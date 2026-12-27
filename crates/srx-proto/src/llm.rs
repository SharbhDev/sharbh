//! Shared `#![no_std]` local-first LLM inference DTOs, enums, and deterministic worker IDs.

use crate::{ContentDigest, EgressTier};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain-separation prefix for canonical deterministic LLM account IDs.
pub const ACCOUNT_ID_DOMAIN: &[u8] = b"srx.llm.account.v1\0";

/// Derives the canonical deterministic 16-byte `account_id` from `(provider, handle_label)`.
pub fn canonical_account_id(provider: &str, handle_label: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(ACCOUNT_ID_DOMAIN);
    hasher.update(provider.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(handle_label.trim().as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// Returns a non-PII 12-hex-character fingerprint safe for telemetry, relay, mobile, and logs.
pub fn account_fingerprint(account_id: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(12);
    for &b in &account_id[..6] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns `true` for the canonical invisible-format table (`ADR-0034`) plus variation
/// selectors `U+FE00..=U+FE0F`.
fn is_invisible_or_bidi(c: char) -> bool {
    crate::unicode::is_invisible_format(c) || matches!(c, '\u{FE00}'..='\u{FE0F}')
}

/// Scrubs a raw account label to prevent leaking emails or credentials over wire or telemetry.
pub fn scrub_handle_label(raw: &str, account_id: [u8; 16]) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_or_bidi(*c))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.contains('@') || looks_like_secret_label(trimmed) {
        return format!("acct-{}", account_fingerprint(account_id));
    }
    if trimmed.len() <= 64 {
        return trimmed.into();
    }
    let mut end = 64usize;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].into()
}

fn looks_like_secret_label(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("-----begin") {
        return true;
    }
    const SECRET_PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "rk_live_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "hf_",
        "npm_",
        "pypi-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "aiza",
        "akia",
        "bearer ",
    ];
    for token in lower
        .split(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '/' | ',' | ';' | '"' | '\''))
    {
        if SECRET_PREFIXES.iter().any(|p| token.starts_with(p)) {
            return true;
        }
        if token.starts_with("eyj") && token.contains('.') && token.len() >= 20 {
            return true;
        }
    }
    SECRET_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Deterministic `WorkerId` bytes for `srx-llm-local` (`0x0194_0000_0000_7000_8000_0000_0000_0001`).
pub const WORKER_ID_LLM_LOCAL_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0001u128.to_be_bytes();

/// Deterministic `WorkerId` bytes for `llama-server` (`0x0194_0000_0000_7000_8000_0000_0000_0002`).
pub const WORKER_ID_LLAMA_SERVER_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0002u128.to_be_bytes();

/// Deterministic `WorkerId` bytes for `srx-llm serve` (`0x0194_0000_0000_7000_8000_0000_0000_0003`).
pub const WORKER_ID_LLM_SERVE_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0003u128.to_be_bytes();

/// Opaque credential pool account handle with redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct AccountHandle(pub String);

impl fmt::Debug for AccountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountHandle([REDACTED])")
    }
}

/// Ordered BLAKE3 prefix/blob digest with redacted `Debug`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct BlobDigest(pub ContentDigest);

impl PartialOrd for BlobDigest {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BlobDigest {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.0.cmp(&other.0.0)
    }
}

impl fmt::Debug for BlobDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobDigest([REDACTED])")
    }
}

/// Prompt-cache retention policy.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum CacheRetention {
    Default = 0,
    None = 1,
}

/// Reason a prompt prefix cache miss occurred.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum CacheMissReason {
    PrefixChanged = 0,
    CacheRetentionNone = 1,
    AccountRotated = 2,
    TtlExpired = 3,
    ProviderEvicted = 4,
    UpstreamHostChanged = 5,
}

/// Billing class assigned to one routed model candidate (`ADR-0014`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum BillingClass {
    LocalFree = 0,
    QuotaPack = 1,
    MeteredPayg = 2,
    ByokDirect = 3,
}

/// Honest Zero-Data-Retention (`ZDR`) assurance tier for a route (`ADR-0014`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ZdrAssurance {
    ContractualDpaPinned = 0,
    SelfReportedAggregator = 1,
    Unverified = 2,
}

/// Rolling rate-limit or subscription quota window classification (`ADR-0014`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum QuotaWindowKind {
    Burst = 0,
    Rolling5h = 1,
    Rolling7d = 2,
    Rolling30d = 3,
}

/// Task intent driving local-first model routing.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ModelIntent {
    Quick = 0,
    Standard = 1,
    Deep = 2,
    Verify = 3,
    LocalPrivate = 4,
    EditPredict = 5,
}

/// Host memory pressure classification shared across `srx-kernel`, `srx-store`, and `srxd`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum PressureLevel {
    Nominal = 0,
    Elevated = 1,
    Critical = 2,
}

/// Lifecycle state of a `resource_grants` lease row.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum LeaseState {
    Active = 0,
    Revoking = 1,
    Released = 2,
}

/// Configured local inference backend mode (`[llm] engine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmEngineMode {
    Interop,
    LocalInfer,
}

/// Configured local KV-cache quantization mode (`[llm] kv_quant`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LlmKvQuant {
    #[default]
    #[serde(rename = "f16")]
    F16,
    #[serde(rename = "q8_0")]
    Q8_0,
    #[serde(rename = "q4_0")]
    Q4_0,
}

impl LlmKvQuant {
    /// Canonical lowercase CLI and config token (`f16`, `q8_0`, or `q4_0`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F16 => "f16",
            Self::Q8_0 => "q8_0",
            Self::Q4_0 => "q4_0",
        }
    }
}

/// Configured routing profile for `ModelIntent::Standard` under `InternetRelay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardProfile {
    LocalOnly,
    Hybrid,
}

/// OS memory-pressure sample fed to `classify_pressure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPressureSample {
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub psi_some_avg10_bps: u16,
    pub cgroup_current_bytes: Option<u64>,
}

/// Wire DTO for `CMD_LEASE_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequestDto {
    pub holder_id: [u8; 16],
    pub task_id: Option<[u8; 16]>,
    pub priority: u8,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub ttl_ns: i64,
    pub parent_grant_id: Option<[u8; 16]>,
    pub enqueued_ns: i64,
    pub pid: Option<u32>,
    pub single_gpu_cap: bool,
}

/// Wire DTO for a granted resource lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrantDto {
    pub grant_id: [u8; 16],
    pub holder_id: [u8; 16],
    pub effective_priority: u8,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub parent_grant_id: Option<[u8; 16]>,
    pub expires_ns: i64,
    pub soft_unload_sent_ns: Option<i64>,
    pub granted_ns: i64,
    pub pid: Option<u32>,
    pub state: LeaseState,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Token usage and cost record carried on terminal `StreamChunk` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmUsage {
    pub input_tokens: u32,
    pub cached_input_tokens: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_creation_input_tokens: u32,
    pub output_tokens: u32,
    pub cache_miss_reason: Option<CacheMissReason>,
    pub estimated_usd_micros: u64,
}

/// Source of reported token usage for an inference stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSource {
    ProviderExact,
    EstimatedOnCancel,
}

/// Terminal reason reported when an inference stream completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    ToolUse,
    Length,
    Cancelled,
    Error,
}

/// Canonical incremental event emitted by `LlmTransport::stream_events()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamEvent {
    Delta(StreamChunk),
    Usage(LlmUsage, UsageSource),
    Done(FinishReason),
}

/// Severity level for `LlmDiagSink` messages emitted by local LLM workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LlmDiagLevel {
    Warn,
    Error,
}

/// Zero-dependency diagnostic sink avoiding `srx-telemetry` coupling in `srx-llm`.
pub trait LlmDiagSink: Send + Sync {
    fn emit(&self, level: LlmDiagLevel, component: &'static str, message: &str);
}

/// No-op diagnostic sink for tests and headless callers.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullDiagSink;

impl LlmDiagSink for NullDiagSink {
    fn emit(&self, _level: LlmDiagLevel, _component: &'static str, _message: &str) {}
}

/// Incremental streaming completion chunk returned by `LlmTransport::stream()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamChunk {
    pub seq: u64,
    pub text_delta: String,
    pub done: bool,
    pub usage: Option<LlmUsage>,
}

/// Wire DTO for `CMD_LLM_INFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmInferRequest {
    pub req_id: u64,
    pub session: [u8; 16],
    pub intent: ModelIntent,
    pub model_id: String,
    pub prompt: String,
    pub max_tokens: u32,
    pub grammar_json: Option<String>,
    pub cache_retention: CacheRetention,
    pub egress_tier: EgressTier,
    pub upstream_host: Option<String>,
    pub upstream_scheme: Option<String>,
    /// Base64url-encoded UTF-8 JSON for `DeclassificationReceipt`.
    pub declassification_receipt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ctx: Option<[u8; 24]>,
}

/// Wire DTO for one streamed inference chunk on `CMD_LLM_INFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmInferChunk {
    pub req_id: u64,
    pub chunk: StreamChunk,
}

/// Wire DTO for `CMD_LLM_STATUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmStatusResponse {
    pub mode: String,
    pub local_infer: bool,
    pub active_engine: Option<String>,
    pub resident_model_sha256: Option<String>,
    pub pressure_level: Option<PressureLevel>,
    pub active_grants: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_cache_bytes: Option<u64>,
}

/// Wire DTO for `CMD_LLM_ROUTE_EXPLAIN` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteExplainRequest {
    pub intent: ModelIntent,
    pub egress_tier: EgressTier,
}

/// Wire DTO for `CMD_LLM_ROUTE_EXPLAIN` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteExplainResponse {
    pub decision: String,
    pub reason: String,
}

/// Wire DTO for `CMD_LLM_MODEL_IMPORT` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelImportRequest {
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_from_staging: Option<String>,
}

/// Wire DTO for `CMD_LLM_MODEL_IMPORT` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelImportResponse {
    pub sha256: String,
    pub bytes: u64,
    pub estimated_mib: u32,
}

/// Wire DTO for `CMD_LLM_RESET_QUARANTINE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetQuarantineRequest {
    pub worker_id: Option<[u8; 16]>,
    pub account_id: Option<[u8; 16]>,
}

/// Wire DTO for `CMD_LLM_ROLLBACK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    pub target: LlmEngineMode,
}

/// Wire DTO for `CMD_LLM_DOCTOR_LOCAL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorLocalResponse {
    pub total_mib: u64,
    pub available_mib: u64,
    pub discovered_engines: Vec<String>,
    pub cas_model_count: u32,
}

/// Wire DTO returned by `CMD_SUP_SPAWN_LLAMA` with redacted `api_key` in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnLlamaResp {
    pub endpoint_url: Option<String>,
    pub uds_path: Option<String>,
    pub api_key: Option<String>,
}

impl fmt::Debug for SpawnLlamaResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpawnLlamaResp")
            .field("endpoint_url", &self.endpoint_url)
            .field("uds_path", &self.uds_path)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Wire DTO for `CMD_WORKER_HEADROOM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadroomReport {
    pub metal_recommended_mib: u32,
    pub used_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_cache_bytes: Option<u64>,
}

/// Structured error payload carried on `FrameFlags::ERROR` frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
}

/// Audit DTO for `AuditCategory::PolicyDecision` route decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDecisionDto {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub intent: String,
    pub egress_tier: String,
    pub engine_kind: String,
    pub model_sha256: Option<String>,
    pub reason: String,
}

/// Audit DTO for `AuditCategory::WorkerHealth` crash events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerHealthDto {
    pub worker_id: [u8; 16],
    pub reason: String,
}

/// Audit DTO for `compute_receipts` inference telemetry rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeReceiptDto {
    pub receipt_id: [u8; 16],
    pub idempotency_key: [u8; 16],
    pub request_digest: [u8; 32],
    pub change_id: [u8; 16],
    pub target_id: String,
    pub input_digest: [u8; 32],
    pub duration_ms: u64,
    pub llm_ms: u64,
    pub cost_micro_usd: u64,
    pub ext_jcs: String,
    pub created_ns: i64,
}

/// One rolling-window quota status entry returned by `CMD_QUOTA_SUMMARY` (`0x032C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaWindowStatusDto {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub window_kind: String,
    pub billing_class: String,
    pub trust_ring: String,
    pub source: String,
    pub draining: bool,
    pub limit_requests: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_at_ns: Option<i64>,
    pub staleness_ms: u64,
    pub updated_ns: i64,
}

/// Response payload for `CMD_QUOTA_SUMMARY` (`0x032C`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSummaryResp {
    pub quota_revision: u64,
    pub active_provider: Option<String>,
    pub active_account_fp: Option<String>,
    pub quarantined_accounts: u32,
    pub draining_accounts: u32,
    pub windows: Vec<QuotaWindowStatusDto>,
}

/// Non-PII credential pool account status returned by `CMD_POOL_STATUS` (`0x032D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolAccountStatusDto {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub trust_ring: String,
    pub status: String,
    pub draining: bool,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub weight: u32,
    pub token_epoch: u64,
    pub cooldown_until_ns: Option<i64>,
    pub updated_ns: i64,
}

/// Response payload for `CMD_POOL_STATUS` (`0x032D`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolStatusResp {
    pub quota_revision: u64,
    pub accounts: Vec<PoolAccountStatusDto>,
}

/// Request payload for `CMD_POOL_ACTION` (`0x032E`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolActionReq {
    pub action: String,
    pub provider: String,
    pub account_fp: String,
    #[serde(default)]
    pub trust_ring: Option<String>,
    #[serde(default)]
    pub expected_token_epoch: Option<u64>,
    #[serde(default)]
    pub surface_kind: Option<String>,
}

/// Response payload for `CMD_POOL_ACTION` (`0x032E`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolActionResp {
    pub ok: bool,
    pub action: String,
    pub account_fp: String,
    pub token_epoch: u64,
    pub quota_revision: u64,
    pub detail: String,
}

/// Hydrated account slot sent from `srxd` to `srx-llm serve` on `CMD_LLM_POOL_HYDRATE` (`0x032F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmPoolHydrateAccountDto {
    pub account_id: [u8; 16],
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub trust_ring: String,
    pub status: String,
    pub draining: bool,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub retry_wall_ms: u64,
    pub cooldown_until_ns: Option<i64>,
    pub weight: u32,
    pub token_epoch: u64,
    pub updated_ns: i64,
}

/// Response payload for `CMD_LLM_POOL_HYDRATE` (`0x032F`, `SocketPlane::Worker | Admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmPoolHydrateResp {
    pub pool_epoch: u64,
    pub accounts: Vec<LlmPoolHydrateAccountDto>,
    pub quotas: Vec<QuotaWindowStatusDto>,
}

#[cfg(test)]
mod quota_pool_tests {
    use super::*;
    use crate::version::{CapFlags, rpc_kind};

    #[test]
    fn quota_pool_cap_opcodes_and_dtos_roundtrip() {
        assert_eq!(CapFlags::QUOTA_POOL_V1.bits(), 1u64 << 28);
        assert_eq!(rpc_kind::CMD_QUOTA_SUMMARY, 0x032C);
        assert_eq!(rpc_kind::CMD_POOL_STATUS, 0x032D);
        assert_eq!(rpc_kind::CMD_POOL_ACTION, 0x032E);
        assert_eq!(rpc_kind::CMD_LLM_POOL_HYDRATE, 0x032F);

        let dto = QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("openai".into()),
            active_account_fp: Some("a1b2c3d4e5f6".into()),
            quarantined_accounts: 1,
            draining_accounts: 1,
            windows: alloc::vec![QuotaWindowStatusDto {
                account_fp: "a1b2c3d4e5f6".into(),
                provider: "openai".into(),
                handle_label: "work".into(),
                window_kind: "rolling_7d".into(),
                billing_class: "quota_pack".into(),
                trust_ring: "org_zdr".into(),
                source: "official_header".into(),
                draining: true,
                limit_requests: Some(100),
                remaining_requests: Some(42),
                limit_tokens: Some(100_000),
                remaining_tokens: Some(50_000),
                reset_at_ns: Some(9_999),
                staleness_ms: 12,
                updated_ns: 9_000,
            }],
        };
        let bytes = postcard::to_allocvec(&dto).unwrap_or_else(|e| panic!("encode: {e}"));
        let back: QuotaSummaryResp =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(back, dto);
    }
}

#[cfg(test)]
mod llm_label_tests {
    use super::*;

    #[test]
    fn scrub_handle_label_blocks_invisible_and_embedded_secret_bypasses() {
        let id = canonical_account_id("openai", "work");
        let expected = format!("acct-{}", account_fingerprint(id));

        assert_eq!(scrub_handle_label("work-primary", id), "work-primary");
        assert_eq!(
            scrub_handle_label("  work\u{202E}\u{E0041}-primary  ", id),
            "work-primary"
        );
        assert_eq!(
            scrub_handle_label("work\u{00AD}\u{2062}\u{206A}\u{3164}\u{FFF9}-primary", id),
            "work-primary"
        );
        assert_eq!(
            scrub_handle_label("s\u{200B}k-proj-1234567890", id),
            expected
        );
        assert_eq!(
            scrub_handle_label("g\u{00AD}hp_1234567890abcdef", id),
            expected
        );
        assert_eq!(
            scrub_handle_label("prod:ghp_1234567890abcdef", id),
            expected
        );
        assert_eq!(scrub_handle_label("key=sk-ant-1234567890", id), expected);
        assert_eq!(scrub_handle_label("hf_1234567890abcdef", id), expected);
        assert_eq!(
            scrub_handle_label("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", id),
            expected
        );
        assert_eq!(
            scrub_handle_label("-----BEGIN PRIVATE KEY-----", id),
            expected
        );
    }
}
