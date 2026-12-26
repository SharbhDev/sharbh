//! Core LLM route traits, redacted handles, cache taxonomy, and errors.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
pub use srx_proto::{
    AccountHandle, BillingClass, BlobDigest, CacheMissReason, CacheRetention, LlmUsage,
    ModelIntent, QuotaWindowKind, StreamChunk, ZdrAssurance,
};
use srx_proto::{IdempotencyKey, SessionId};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use thiserror::Error;
use tokio::sync::mpsc;

/// Rotation strategy for the account pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RotationStrategy {
    StickyCache,
    FillFirst,
    WeightedTier,
    LeastLoaded,
}

/// Authentication kind for one account slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthKind {
    StaticApiKey,
    OAuth,
}

/// RAII lease guard keeping `active_requests` accurate across async calls.
#[derive(Debug)]
pub struct AccountLeaseGuard {
    handle: AccountHandle,
    active_counter: Arc<AtomicU32>,
}

fn atomic_saturating_inc(counter: &AtomicU32) {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        let next = cur.saturating_add(1);
        match counter.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

fn atomic_saturating_dec(counter: &AtomicU32) {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        let next = cur.saturating_sub(1);
        match counter.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

impl Clone for AccountLeaseGuard {
    fn clone(&self) -> Self {
        atomic_saturating_inc(&self.active_counter);
        Self {
            handle: self.handle.clone(),
            active_counter: Arc::clone(&self.active_counter),
        }
    }
}

impl AccountLeaseGuard {
    /// Constructs a guard for an already-incremented `active_counter`.
    pub fn new(handle: AccountHandle, active_counter: Arc<AtomicU32>) -> Self {
        Self {
            handle,
            active_counter,
        }
    }

    /// Returns the opaque credential handle.
    pub fn handle(&self) -> &AccountHandle {
        &self.handle
    }

    /// Returns the current active request count for this account.
    pub fn active_count(&self) -> u32 {
        self.active_counter.load(Ordering::SeqCst)
    }
}

impl Drop for AccountLeaseGuard {
    fn drop(&mut self) {
        atomic_saturating_dec(&self.active_counter);
    }
}

/// Trust boundary classification for a discovered or supervised local engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeClass {
    SupervisedAirgap,
    DiscoveredBestEffort,
    PersonalMeshSupervised,
}

/// Static JSON-schema enforcement tier for each local or proxy [`EngineKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrammarTier {
    JsonSchemaConstrained,
    JsonSchemaPostValidated,
}

/// Capabilities reported by an [`LlmTransport`] engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCapabilities {
    pub supports_sse: bool,
    pub supports_grammar: bool,
    pub supports_lookup: bool,
    pub max_ctx_tokens: u32,
}

/// Resident KV-cache telemetry reported by an [`LlmTransport`] engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvResidencyStats {
    pub kv_cache_bytes: u64,
    pub kv_quant: String,
    pub slot_id: u8,
}

/// Health and quarantine state for one account handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuarantineState {
    Active,
    Cooldown {
        until_ns: i64,
        retry_count: u8,
    },
    QuotaDepleted {
        until_ns: i64,
        window: QuotaWindowKind,
    },
    AuthExpired {
        refresh_in_flight: bool,
    },
    Quarantined {
        reason_code: u16,
    },
}

/// Output grammar constraint enforced outside tool policy evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrammarConstraint {
    None,
    JsonObject,
    JsonSchema(String),
    Ebnf(String),
}

const fn default_cache_retention() -> CacheRetention {
    CacheRetention::Default
}

fn is_default_cache_retention(r: &CacheRetention) -> bool {
    *r == CacheRetention::Default
}

/// Wire request sent to the gated Phase 2 `srx-llm-local` worker (`0x031F`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerInferReq {
    pub req_id: u64,
    pub model_label: String,
    pub prompt: String,
    pub max_tokens: u32,
    pub grammar: GrammarConstraint,
    pub intent: ModelIntent,
    #[serde(
        default = "default_cache_retention",
        skip_serializing_if = "is_default_cache_retention"
    )]
    pub cache_retention: CacheRetention,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ctx: Option<[u8; 24]>,
}

/// Wire request revoking a worker GPU/memory lease (`0x0321`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRevoke {
    pub grant_id: [u8; 16],
    pub grace_ms: u64,
}

/// Wire acknowledgment for [`LeaseRevoke`] (`0x0321`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRevokeAck {
    pub grant_id: [u8; 16],
    pub released: bool,
}

/// Cooperative cancellation token for LLM streams (`V-LLM-11`).
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancelToken {
    /// Creates an active cancellation token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals cancellation to the active stream and wakes all waiters.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// Returns `true` after a caller cancels this token.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Exposes the underlying `Notify` handle for `biased;` `tokio::select!` loops.
    pub fn notify_handle(&self) -> &Arc<tokio::sync::Notify> {
        &self.notify
    }

    /// Resolves when a caller cancels this token, with no lost wakeups.
    pub async fn cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Maximum raw base64 bytes allowed for one multimodal attachment (`4 MiB`).
pub const MAX_ATTACHMENT_BASE64_BYTES: usize = 4 * 1024 * 1024;

/// Multimodal attachment carried alongside an LLM prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmAttachment {
    pub media_type: String,
    pub base64_data: String,
}

impl LlmAttachment {
    /// Validates attachment MIME type and size cap.
    pub fn validate(&self) -> Result<(), LlmError> {
        let valid_token = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
        };
        let valid_media = self.media_type.len() <= 128
            && self
                .media_type
                .split_once('/')
                .is_some_and(|(kind, subtype)| valid_token(kind) && valid_token(subtype));
        if !valid_media {
            return Err(LlmError::TransportFailed {
                detail: "invalid attachment media_type".to_owned(),
            });
        }
        if self.base64_data.len() > MAX_ATTACHMENT_BASE64_BYTES {
            return Err(LlmError::PromptTooLarge {
                bytes: self.base64_data.len(),
                cap_bytes: MAX_ATTACHMENT_BASE64_BYTES,
            });
        }
        if self.base64_data.is_empty()
            || !self
                .base64_data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid attachment base64_data".to_owned(),
            });
        }
        Ok(())
    }
}

/// Optional native tool-calling, reasoning, and vision extensions for [`LlmRequest`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRequestExtras {
    #[serde(default)]
    pub tools_json: Option<String>,
    #[serde(default)]
    pub tool_choice: Option<String>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub attachments: Vec<LlmAttachment>,
}

/// Request payload dispatched through an [`LlmTransport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRequest {
    pub session: SessionId,
    pub idempotency_key: IdempotencyKey,
    pub prefix_hash: BlobDigest,
    pub model_id: String,
    pub intent: ModelIntent,
    pub cache_retention: CacheRetention,
    pub grammar: GrammarConstraint,
    pub max_output_tokens: u32,
    pub messages_json: String,
    #[serde(default)]
    pub declassification_receipt_b64: Option<String>,
    #[serde(default)]
    pub upstream_host: Option<String>,
    #[serde(default)]
    pub upstream_scheme: Option<String>,
    #[serde(default)]
    pub upstream_path: Option<String>,
    #[serde(default)]
    pub wire_protocol: Option<crate::sse::WireProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ctx: Option<[u8; 24]>,
}

/// Typed errors emitted by `srx-llm`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LlmError {
    #[error("account pool exhausted for provider {provider}")]
    PoolExhausted { provider: String },
    #[error("rate limited with retry delay {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("quota window {window:?} exhausted until {reset_at_ns}")]
    QuotaWindowExhausted {
        window: QuotaWindowKind,
        reset_at_ns: i64,
    },
    #[error("dynamic aggregator suffix blocked for model {model_id}")]
    DynamicAggregatorSuffixBlocked { model_id: String },
    #[error("retry cap reached after {attempts} attempts")]
    RetryCapExceeded { attempts: u8 },
    #[error("billing cap reached")]
    BillingExhausted,
    #[error("permission denied with HTTP {status}")]
    PermissionDenied { status: u16 },
    #[error("grammar validation rejected payload")]
    GrammarRejected,
    #[error("VRAM soft unload timed out after {timeout_ms} ms")]
    UnloadTimeout { timeout_ms: u64 },
    #[error("model requires {required_mb} MiB but host cap is {budget_mb} MiB")]
    InsufficientMemory { required_mb: u32, budget_mb: u32 },
    #[error("unsupported KV quantization {quant}; expected Q8_0 or Q4_0")]
    UnsupportedKvQuant { quant: String },
    #[error("unsupported GGUF architecture: {arch}")]
    UnsupportedModelArch { arch: String },
    #[error("residency transition blocked; retry after {retry_after_ms} ms")]
    ResidencyHysteresisActive { retry_after_ms: u64 },
    #[error("prompt length {bytes} exceeds cap {cap_bytes}")]
    PromptTooLarge { bytes: usize, cap_bytes: usize },
    #[error("weight digest mismatch: expected {expected}, got {actual}")]
    WeightDigestMismatch { expected: String, actual: String },
    #[error("airgap policy blocked remote provider")]
    AirgapBlocked,
    #[error("availability hold ({reason:?})")]
    AvailabilityHold { reason: srx_proto::HoldReason },
    #[error("stream cancelled before completion")]
    StreamCancelled,
    #[error("non-loopback endpoint rejected: {endpoint}")]
    NonLoopbackRejected { endpoint: String },
    #[error("no eligible model candidate for intent {intent:?}")]
    NoEligibleCandidate { intent: ModelIntent },
    #[error("spend lease '{lease_id}' expired at {expires_ns}")]
    SpendLeaseExpired { lease_id: String, expires_ns: i64 },
    #[error(
        "spend lease '{lease_id}' exceeded: requested {requested_micro_usd} micro-USD, remaining {remaining_micro_usd} micro-USD"
    )]
    SpendLeaseExceeded {
        lease_id: String,
        requested_micro_usd: u64,
        remaining_micro_usd: u64,
    },
    #[error("pricing unavailable for model '{model_id}' under active spend lease")]
    SpendLeasePricingUnknown { model_id: String },
    #[error("spend lease store failure: {detail}")]
    SpendLeaseStoreFailed { detail: String },
    #[error("route attestation verification failed: {detail}")]
    RouteAttestationInvalid { detail: String },
    #[error("transport failed: {detail}")]
    TransportFailed { detail: String },
}

/// Transport boundary for loopback engine and `.no_auth()` proxy calls.
#[async_trait]
pub trait LlmTransport: Send + Sync + 'static {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError>;

    async fn stream(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError>;

    async fn soft_unload(&self, timeout_ms: u64) -> Result<(), LlmError>;

    fn capabilities(&self) -> Result<EngineCapabilities, LlmError> {
        Ok(EngineCapabilities::default())
    }

    fn kv_stats(&self) -> Result<Option<KvResidencyStats>, LlmError> {
        Ok(None)
    }
}

/// Pool manager with sticky-cache pins, cooldowns, and single-flight refresh.
#[async_trait]
pub trait CredentialPool: Send + Sync + 'static {
    async fn select(
        &self,
        provider: &str,
        strategy: RotationStrategy,
        prefix_hash: BlobDigest,
    ) -> Result<AccountLeaseGuard, LlmError>;

    async fn report_status(
        &self,
        account: &AccountHandle,
        http_status: u16,
        retry_after_ms: Option<u64>,
    ) -> QuarantineState;

    async fn report_quota_window_exhausted(
        &self,
        account: &AccountHandle,
        window: QuotaWindowKind,
        reset_after_ms: u64,
    ) -> QuarantineState {
        let _ = (account, window, reset_after_ms);
        QuarantineState::Active
    }

    async fn refresh_once(&self, account: &AccountHandle) -> Result<(), LlmError>;
}

/// Offline catalog interface for bundled `models.dev` metadata.
pub trait ModelCatalog: Send + Sync + 'static {
    fn context_window(&self, model_id: &str) -> Option<u32>;
    fn price_micros_per_mtok(&self, model_id: &str) -> Option<(u64, u64)>;
    fn provider_count(&self) -> usize;
    fn catalog_digest(&self) -> BlobDigest;
}

#[cfg(test)]
mod tests {
    use super::{AccountHandle, AccountLeaseGuard};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn account_lease_guard_clone_increments_and_drop_restores_without_underflow() {
        let counter = Arc::new(AtomicU32::new(1));
        let guard =
            AccountLeaseGuard::new(AccountHandle("acct-1".to_owned()), Arc::clone(&counter));
        assert_eq!(guard.active_count(), 1);

        let cloned = guard.clone();
        assert_eq!(counter.load(Ordering::SeqCst), 2);
        assert_eq!(cloned.active_count(), 2);

        drop(cloned);
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        drop(guard);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn account_lease_guard_drop_saturates_at_zero_instead_of_wrapping() {
        let counter = Arc::new(AtomicU32::new(0));
        let guard =
            AccountLeaseGuard::new(AccountHandle("acct-0".to_owned()), Arc::clone(&counter));
        drop(guard);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}
