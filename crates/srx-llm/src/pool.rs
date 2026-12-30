//! Sticky-cache credential pool with single-flight OAuth refresh (`V-LLM-01..04`).

use crate::{
    AccountHandle, AccountLeaseGuard, AuthKind, BlobDigest, CredentialPool, LlmError,
    MAX_QUOTA_WINDOW_MS, QuarantineState, QuotaWindowKind, RotationStrategy,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub use srx_proto::{
    ACCOUNT_ID_DOMAIN, account_fingerprint, canonical_account_id, scrub_handle_label,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as AsyncMutex;

/// Maximum retry attempts for HTTP `429` or `529` responses.
pub const MAX_RETRY_ATTEMPTS: u8 = 5;
/// Maximum total retry duration in milliseconds.
pub const MAX_RETRY_WALL_MS: u64 = 120_000;
/// Consecutive transient faults before an account enters quarantine.
pub const MAX_CONSECUTIVE_FAULTS: u8 = 3;
/// Maximum number of sticky-cache pins retained in memory.
pub const MAX_STICKY_PINS: usize = 4_096;
/// Maximum number of rotation decisions retained for `srx llm pool explain`.
pub const MAX_ROTATION_LEDGER: usize = 256;
/// Maximum number of providers registered in one pool.
pub const MAX_PROVIDERS: usize = 64;
/// Maximum number of accounts registered per provider.
pub const MAX_ACCOUNTS_PER_PROVIDER: usize = 64;
/// Timeout for one single-flight token refresh call in milliseconds.
pub const DEFAULT_REFRESH_TIMEOUT_MS: u64 = 10_000;
const MAX_POOL_ID_BYTES: usize = 256;

fn is_safe_pool_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_POOL_ID_BYTES
        && s.trim() == s
        && !s.chars().any(srx_proto::is_invisible_or_control)
}

/// Trust equivalence ring restricting automatic cross-account rotation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrustRing {
    Local = 0,
    OrgZdr = 1,
    #[default]
    Personal = 2,
    Mesh = 3,
}

impl TrustRing {
    /// Returns the canonical wire string for this trust ring.
    pub const fn wire_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::OrgZdr => "org_zdr",
            Self::Personal => "personal",
            Self::Mesh => "mesh",
        }
    }

    /// Returns `true` when auto-rotation from `self` to `target` preserves trust boundaries.
    pub const fn allows_auto_rotation(self, target: Self, allow_local_downgrade: bool) -> bool {
        match (self, target) {
            (Self::OrgZdr, Self::OrgZdr) => true,
            (Self::Personal, Self::Personal | Self::OrgZdr) => true,
            (Self::Local, Self::Local) => true,
            (Self::Mesh, Self::Mesh) => true,
            (Self::OrgZdr | Self::Personal | Self::Mesh, Self::Local) => allow_local_downgrade,
            _ => false,
        }
    }
}

/// Cause recorded for one credential-pool routing decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RotationTrigger {
    InitialAssign,
    StickyHit,
    SoftCapDrain,
    RateLimited429,
    QuotaDepleted,
    AuthExpired,
    Quarantined,
    ManualPin,
    ManualRotate,
    AccountReset,
}

/// Non-PII audit entry kept in the bounded 256-entry rotation ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationDecisionRecord {
    pub timestamp_ns: i64,
    pub provider: String,
    pub thread_id: Option<String>,
    pub from_account_fp: Option<String>,
    pub to_account_fp: String,
    pub trigger: RotationTrigger,
    pub trust_ring: TrustRing,
    pub cache_rebuild_expected: bool,
    pub note: String,
}

/// Sync snapshot emitted whenever an account transitions state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSyncUpdate {
    pub account_id: [u8; 16],
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: AuthKind,
    pub trust_ring: TrustRing,
    pub draining: bool,
    pub status: QuarantineState,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub retry_wall_ms: u64,
    pub weight: u32,
}

impl PoolSyncUpdate {
    /// Converts `status` to its canonical `CMD_LLM_POOL_SYNC` wire string.
    pub const fn status_wire(&self) -> &'static str {
        match self.status {
            QuarantineState::Active => "healthy",
            QuarantineState::Cooldown { .. } | QuarantineState::QuotaDepleted { .. } => "cooldown",
            QuarantineState::AuthExpired { .. } => "auth_expired",
            QuarantineState::Quarantined { .. } => "quarantined",
        }
    }

    /// Converts `auth_kind` to its canonical `CMD_LLM_POOL_SYNC` wire string.
    pub const fn auth_kind_wire(&self) -> &'static str {
        match self.auth_kind {
            AuthKind::StaticApiKey => "static_api_key",
            AuthKind::OAuth => "oauth",
        }
    }

    /// Converts `trust_ring` to its canonical `CMD_LLM_POOL_SYNC` wire string.
    pub const fn trust_ring_wire(&self) -> &'static str {
        self.trust_ring.wire_str()
    }

    /// Extracts optional `cooldown_until_ns` when in [`QuarantineState::Cooldown`] or [`QuarantineState::QuotaDepleted`].
    pub const fn cooldown_until_ns(&self) -> Option<i64> {
        match self.status {
            QuarantineState::Cooldown { until_ns, .. }
            | QuarantineState::QuotaDepleted { until_ns, .. } => Some(until_ns),
            _ => None,
        }
    }
}

/// Live account metadata snapshot preserved across `CMD_LLM_POOL_SYNC` quota updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSyncMeta {
    pub auth_kind: AuthKind,
    pub trust_ring: TrustRing,
    pub draining: bool,
    pub weight: u32,
    pub consecutive_faults: u8,
    pub retry_wall_ms: u64,
    pub status: QuarantineState,
    pub reason_code: Option<String>,
    pub cooldown_until_ns: Option<i64>,
}

impl AccountSyncMeta {
    /// Converts `auth_kind` to its canonical `CMD_LLM_POOL_SYNC` wire string.
    pub const fn auth_kind_wire(&self) -> &'static str {
        match self.auth_kind {
            AuthKind::StaticApiKey => "static_api_key",
            AuthKind::OAuth => "oauth",
        }
    }

    /// Converts `trust_ring` to its canonical `CMD_LLM_POOL_SYNC` wire string.
    pub const fn trust_ring_wire(&self) -> &'static str {
        self.trust_ring.wire_str()
    }

    /// Converts `status` to its canonical `CMD_LLM_POOL_SYNC` wire string.
    pub const fn status_wire(&self) -> &'static str {
        match self.status {
            QuarantineState::Active => "healthy",
            QuarantineState::Cooldown { .. } | QuarantineState::QuotaDepleted { .. } => "cooldown",
            QuarantineState::AuthExpired { .. } => "auth_expired",
            QuarantineState::Quarantined { .. } => "quarantined",
        }
    }
}

/// Sink notified outside `PoolInner` locks on account state transitions.
pub trait PoolSyncSink: Send + Sync {
    fn sync_account(&self, row: PoolSyncUpdate);
}

/// Derives the deterministic 16-byte `account_id` from `handle`.
pub fn derive_account_id(handle: &AccountHandle) -> [u8; 16] {
    let digest = Sha256::digest(handle.0.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// Callback called once for each refresh cycle of an expired account.
#[async_trait]
pub trait TokenRefresher: Send + Sync + 'static {
    async fn refresh(&self, account: &AccountHandle) -> Result<(), LlmError>;
}

struct AccountSlot {
    handle: AccountHandle,
    auth_kind: AuthKind,
    trust_ring: TrustRing,
    draining: bool,
    weight: u32,
    active_requests: Arc<AtomicU32>,
    state: QuarantineState,
    consecutive_faults: u8,
    retry_wall_ms: u64,
    refresh_epoch: u64,
    refresh_lock: Arc<AsyncMutex<()>>,
}

impl AccountSlot {
    fn canonical_id(&self, provider: &str) -> [u8; 16] {
        canonical_account_id(provider, &self.handle.0)
    }

    fn fingerprint(&self, provider: &str) -> String {
        account_fingerprint(self.canonical_id(provider))
    }

    fn to_sync_update(&self, provider: &str) -> PoolSyncUpdate {
        let reason_code = match self.state {
            QuarantineState::Quarantined { reason_code } => Some(reason_code.to_string()),
            QuarantineState::AuthExpired { .. } => Some("401".to_owned()),
            QuarantineState::QuotaDepleted { window, .. } => Some(
                match window {
                    QuotaWindowKind::Burst => "quota_burst",
                    QuotaWindowKind::Rolling5h => "quota_5h",
                    QuotaWindowKind::Rolling7d => "quota_7d",
                    QuotaWindowKind::Rolling30d => "quota_30d",
                }
                .to_owned(),
            ),
            _ => None,
        };
        let account_id = self.canonical_id(provider);
        PoolSyncUpdate {
            account_id,
            account_fp: account_fingerprint(account_id),
            provider: provider.to_owned(),
            handle_label: scrub_handle_label(&self.handle.0, account_id),
            auth_kind: self.auth_kind,
            trust_ring: self.trust_ring,
            draining: self.draining,
            status: self.state,
            reason_code,
            consecutive_faults: self.consecutive_faults,
            retry_wall_ms: self.retry_wall_ms,
            weight: self.weight,
        }
    }
}

/// Cumulative 3 AM telemetry counters for credential pool rotation and quota parsing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolTelemetrySnapshot {
    pub rotation_thrash_total: u64,
    pub quota_header_parse_fallback_total: u64,
    pub oauth_refresh_timeout_total: u64,
    pub cache_miss_on_account_rotation_total: u64,
}

/// Maximum in-memory prompt-cache prefix leases tracked by [`StickyCredentialPool`].
pub const MAX_KV_PREFIX_LEASES: usize = 512;

/// In-memory prompt-cache prefix lease entry with expiry and hit tracking (`ADR-0038` §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvPrefixLeaseEntry {
    pub spec: srx_proto::KvPrefixLeaseSpec,
    pub expires_ns: i64,
    pub hit_count: u64,
}

struct PoolInner {
    providers: BTreeMap<String, Vec<AccountSlot>>,
    sticky_pins: BTreeMap<(String, BlobDigest), AccountHandle>,
    pin_order: VecDeque<(String, BlobDigest)>,
    thread_pins: BTreeMap<(String, String), AccountHandle>,
    thread_pin_order: VecDeque<(String, String)>,
    kv_prefix_leases: BTreeMap<[u8; 16], KvPrefixLeaseEntry>,
    rotation_ledger: VecDeque<RotationDecisionRecord>,
    telemetry: PoolTelemetrySnapshot,
    rr_cursor: usize,
}

impl PoolInner {
    fn record_rotation(&mut self, record: RotationDecisionRecord) {
        if record
            .from_account_fp
            .as_deref()
            .is_some_and(|from| from != record.to_account_fp)
        {
            self.telemetry.cache_miss_on_account_rotation_total = self
                .telemetry
                .cache_miss_on_account_rotation_total
                .saturating_add(1);
        }
        if let Some(tid) = record.thread_id.as_deref()
            && record.from_account_fp.is_some()
        {
            let recent_same_thread = self
                .rotation_ledger
                .iter()
                .filter(|prev| {
                    prev.provider == record.provider
                        && prev.thread_id.as_deref() == Some(tid)
                        && prev.from_account_fp.is_some()
                        && record.timestamp_ns.saturating_sub(prev.timestamp_ns) <= 60_000_000_000
                })
                .count();
            if recent_same_thread >= 1 {
                self.telemetry.rotation_thrash_total =
                    self.telemetry.rotation_thrash_total.saturating_add(1);
            }
        }
        while self.rotation_ledger.len() >= MAX_ROTATION_LEDGER {
            self.rotation_ledger.pop_front();
        }
        self.rotation_ledger.push_back(record);
    }

    fn set_thread_pin(&mut self, provider: &str, thread_id: &str, handle: AccountHandle) {
        let key = (provider.to_owned(), thread_id.to_owned());
        if !self.thread_pins.contains_key(&key) {
            while self.thread_pins.len() >= MAX_STICKY_PINS {
                if let Some(oldest) = self.thread_pin_order.pop_front() {
                    self.thread_pins.remove(&oldest);
                } else {
                    break;
                }
            }
            self.thread_pin_order.push_back(key.clone());
        }
        self.thread_pins.insert(key, handle);
    }

    fn set_prefix_pin(&mut self, provider: &str, prefix_hash: BlobDigest, handle: AccountHandle) {
        let key = (provider.to_owned(), prefix_hash);
        if !self.sticky_pins.contains_key(&key) {
            while self.sticky_pins.len() >= MAX_STICKY_PINS {
                if let Some(oldest) = self.pin_order.pop_front() {
                    self.sticky_pins.remove(&oldest);
                } else {
                    break;
                }
            }
            self.pin_order.push_back(key.clone());
        }
        self.sticky_pins.insert(key, handle);
    }
}

struct RefreshInFlightGuard<'a> {
    inner: &'a Mutex<PoolInner>,
    account: &'a AccountHandle,
    armed: bool,
}

impl Drop for RefreshInFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for slots in inner.providers.values_mut() {
            if let Some(slot) = slots.iter_mut().find(|s| &s.handle == self.account) {
                if matches!(
                    slot.state,
                    QuarantineState::AuthExpired {
                        refresh_in_flight: true
                    }
                ) {
                    slot.state = QuarantineState::AuthExpired {
                        refresh_in_flight: false,
                    };
                }
                break;
            }
        }
    }
}

/// Pure-Rust credential pool with single-flight refresh and status taxonomy.
pub struct StickyCredentialPool {
    inner: Mutex<PoolInner>,
    refresher: Arc<dyn TokenRefresher>,
    sync_sink: Mutex<Option<Arc<dyn PoolSyncSink>>>,
    now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    total_refreshes: AtomicU64,
}

impl StickyCredentialPool {
    /// Creates an empty pool with the given [`TokenRefresher`].
    pub fn new(refresher: Arc<dyn TokenRefresher>) -> Self {
        Self::with_clock(refresher, Arc::new(system_now_ns))
    }

    /// Creates an empty pool with an injectable clock for deterministic tests.
    pub fn with_clock(
        refresher: Arc<dyn TokenRefresher>,
        now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            inner: Mutex::new(PoolInner {
                providers: BTreeMap::new(),
                sticky_pins: BTreeMap::new(),
                pin_order: VecDeque::new(),
                thread_pins: BTreeMap::new(),
                thread_pin_order: VecDeque::new(),
                kv_prefix_leases: BTreeMap::new(),
                rotation_ledger: VecDeque::new(),
                telemetry: PoolTelemetrySnapshot::default(),
                rr_cursor: 0,
            }),
            refresher,
            sync_sink: Mutex::new(None),
            now_ns_fn,
            total_refreshes: AtomicU64::new(0),
        }
    }

    /// Attaches a sink notified outside `PoolInner` locks on state transitions.
    pub fn set_sync_sink(&self, sink: Arc<dyn PoolSyncSink>) {
        let mut guard = self.sync_sink.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(sink);
    }

    /// Admits an in-memory prompt-cache prefix lease when TTL, token floor, taint wall,
    /// and breakeven hit-rate gates pass (`ADR-0038` §4).
    pub fn admit_kv_prefix_lease(
        &self,
        spec: srx_proto::KvPrefixLeaseSpec,
        expected_hit_rate_bp: u32,
    ) -> Result<KvPrefixLeaseEntry, LlmError> {
        if !spec.should_admit_cache_write(expected_hit_rate_bp) {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "kv prefix lease rejected by ADR-0038 gate (tokens={}, ttl_secs={}, expected_bp={expected_hit_rate_bp}, breakeven_bp={}, trust_rank={:?}, isolated={})",
                    spec.prefix_tokens,
                    spec.ttl_secs,
                    spec.breakeven_hit_rate_bp(),
                    spec.trust_rank,
                    spec.isolated_cache_key
                ),
            });
        }
        let now_ns = (self.now_ns_fn)();
        let expires_ns =
            now_ns.saturating_add(i64::from(spec.ttl_secs).saturating_mul(1_000_000_000));
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .kv_prefix_leases
            .retain(|_, entry| now_ns <= entry.expires_ns);
        if inner.kv_prefix_leases.len() >= MAX_KV_PREFIX_LEASES
            && !inner.kv_prefix_leases.contains_key(&spec.lease_id)
            && let Some((&oldest_id, _)) = inner
                .kv_prefix_leases
                .iter()
                .min_by_key(|(_, entry)| entry.expires_ns)
        {
            inner.kv_prefix_leases.remove(&oldest_id);
        }
        let entry = KvPrefixLeaseEntry {
            spec,
            expires_ns,
            hit_count: 0,
        };
        inner
            .kv_prefix_leases
            .insert(entry.spec.lease_id, entry.clone());
        Ok(entry)
    }

    /// Looks up a live prompt-cache prefix lease, pruning it if expired and incrementing `hit_count`.
    pub fn lookup_kv_prefix_lease(&self, lease_id: [u8; 16]) -> Option<KvPrefixLeaseEntry> {
        let now_ns = (self.now_ns_fn)();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let expired = inner
            .kv_prefix_leases
            .get(&lease_id)
            .is_some_and(|entry| now_ns > entry.expires_ns);
        if expired {
            inner.kv_prefix_leases.remove(&lease_id);
            return None;
        }
        let entry = inner.kv_prefix_leases.get_mut(&lease_id)?;
        entry.hit_count = entry.hit_count.saturating_add(1);
        Some(entry.clone())
    }

    /// Selects a sticky account while looking up and honoring a live `kv_prefix_leases` entry.
    ///
    /// Uses the lease `prefix_sha256` digest for pinning when `lease_id` is live and matches
    /// `provider`. Expired, missing, or mismatched leases fall back to `fallback_prefix_hash`.
    #[allow(clippy::too_many_arguments)]
    pub async fn route_with_prefix_lease(
        &self,
        provider: &str,
        thread_id: &str,
        lease_id: [u8; 16],
        fallback_prefix_hash: BlobDigest,
        required_ring: Option<TrustRing>,
        allow_local_downgrade: bool,
    ) -> Result<(AccountLeaseGuard, Option<KvPrefixLeaseEntry>), LlmError> {
        let active_lease = {
            let now_ns = (self.now_ns_fn)();
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let expired = inner
                .kv_prefix_leases
                .get(&lease_id)
                .is_some_and(|entry| now_ns > entry.expires_ns);
            if expired {
                inner.kv_prefix_leases.remove(&lease_id);
                None
            } else {
                inner.kv_prefix_leases.get_mut(&lease_id).and_then(|entry| {
                    if entry.spec.provider_id != provider {
                        return None;
                    }
                    entry.hit_count = entry.hit_count.saturating_add(1);
                    Some(entry.clone())
                })
            }
        };
        let prefix_hash = match &active_lease {
            Some(entry) => BlobDigest(srx_proto::ContentDigest(entry.spec.prefix_sha256)),
            None => fallback_prefix_hash,
        };
        let guard = self
            .select_for_thread(
                provider,
                thread_id,
                RotationStrategy::StickyCache,
                prefix_hash,
                required_ring,
                allow_local_downgrade,
            )
            .await?;
        Ok((guard, active_lease))
    }

    fn emit_sync(&self, update: Option<PoolSyncUpdate>) {
        let Some(row) = update else {
            return;
        };
        let sink = self
            .sync_sink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(s) = sink {
            s.sync_account(row);
        }
    }

    /// Registers one opaque account handle under `provider` defaulting to [`AuthKind::OAuth`].
    pub async fn add_account(&self, provider: &str, handle: AccountHandle, weight: u32) {
        self.add_account_with_kind(provider, handle, weight, AuthKind::OAuth)
            .await;
    }

    /// Registers one opaque account handle with an explicit [`AuthKind`].
    pub async fn add_account_with_kind(
        &self,
        provider: &str,
        handle: AccountHandle,
        weight: u32,
        auth_kind: AuthKind,
    ) {
        let ring =
            if provider.eq_ignore_ascii_case("local") || provider.eq_ignore_ascii_case("ollama") {
                TrustRing::Local
            } else {
                TrustRing::Personal
            };
        self.add_account_with_ring(provider, handle, weight, auth_kind, ring)
            .await;
    }

    /// Registers one opaque account handle with an explicit [`AuthKind`] and [`TrustRing`].
    pub async fn add_account_with_ring(
        &self,
        provider: &str,
        handle: AccountHandle,
        weight: u32,
        auth_kind: AuthKind,
        trust_ring: TrustRing,
    ) {
        if !is_safe_pool_id(provider) || !is_safe_pool_id(&handle.0) {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (existing_provider, slots) in &inner.providers {
            if existing_provider != provider && slots.iter().any(|s| s.handle == handle) {
                return;
            }
        }
        if !inner.providers.contains_key(provider) && inner.providers.len() >= MAX_PROVIDERS {
            return;
        }
        let slots = inner.providers.entry(provider.to_owned()).or_default();
        if let Some(existing) = slots.iter_mut().find(|s| s.handle == handle) {
            existing.weight = weight.max(1);
            existing.auth_kind = auth_kind;
            existing.trust_ring = trust_ring;
            return;
        }
        if slots.len() >= MAX_ACCOUNTS_PER_PROVIDER {
            return;
        }
        slots.push(AccountSlot {
            handle,
            auth_kind,
            trust_ring,
            draining: false,
            weight: weight.max(1),
            active_requests: Arc::new(AtomicU32::new(0)),
            state: QuarantineState::Active,
            consecutive_faults: 0,
            retry_wall_ms: 0,
            refresh_epoch: 0,
            refresh_lock: Arc::new(AsyncMutex::new(())),
        });
    }

    /// Updates the [`TrustRing`] assigned to a registered account handle.
    pub fn set_trust_ring(&self, handle: &AccountHandle, ring: TrustRing) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for slots in inner.providers.values_mut() {
            if let Some(slot) = slots.iter_mut().find(|s| &s.handle == handle) {
                slot.trust_ring = ring;
                return true;
            }
        }
        false
    }

    fn parse_hydrated_slot_fields(
        acct: &srx_proto::LlmPoolHydrateAccountDto,
    ) -> (AuthKind, TrustRing, QuarantineState) {
        let auth_kind = if acct.auth_kind == "oauth" {
            AuthKind::OAuth
        } else {
            AuthKind::StaticApiKey
        };
        let trust_ring = match acct.trust_ring.as_str() {
            "local" => TrustRing::Local,
            "org_zdr" => TrustRing::OrgZdr,
            "mesh" => TrustRing::Mesh,
            _ => TrustRing::Personal,
        };
        let state = match acct.status.as_str() {
            "quarantined" => QuarantineState::Quarantined {
                reason_code: acct
                    .reason_code
                    .as_deref()
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(403),
            },
            "auth_expired" => QuarantineState::AuthExpired {
                refresh_in_flight: false,
            },
            "cooldown" => QuarantineState::Cooldown {
                until_ns: acct.cooldown_until_ns.unwrap_or(0),
                retry_count: acct.consecutive_faults.max(1),
            },
            _ => QuarantineState::Active,
        };
        (auth_kind, trust_ring, state)
    }

    /// Hydrates one persisted account from `srxd` without emitting a `PoolSyncSink` echo.
    pub fn hydrate_account(&self, acct: &srx_proto::LlmPoolHydrateAccountDto) {
        let (auth_kind, trust_ring, state) = Self::parse_hydrated_slot_fields(acct);
        let handle = AccountHandle(acct.handle_label.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (existing_provider, slots) in &inner.providers {
            if existing_provider != &acct.provider && slots.iter().any(|s| s.handle == handle) {
                return;
            }
        }
        if !inner.providers.contains_key(&acct.provider) && inner.providers.len() >= MAX_PROVIDERS {
            return;
        }
        let slots = inner.providers.entry(acct.provider.clone()).or_default();
        if let Some(existing) = slots.iter_mut().find(|s| s.handle == handle) {
            existing.auth_kind = auth_kind;
            existing.trust_ring = trust_ring;
            existing.draining = acct.draining;
            existing.weight = acct.weight.max(1);
            existing.state = state;
            existing.consecutive_faults = acct.consecutive_faults;
            existing.retry_wall_ms = acct.retry_wall_ms;
            existing.refresh_epoch = acct.token_epoch;
            return;
        }
        if slots.len() >= MAX_ACCOUNTS_PER_PROVIDER {
            return;
        }
        slots.push(AccountSlot {
            handle,
            auth_kind,
            trust_ring,
            draining: acct.draining,
            weight: acct.weight.max(1),
            active_requests: Arc::new(AtomicU32::new(0)),
            state,
            consecutive_faults: acct.consecutive_faults,
            retry_wall_ms: acct.retry_wall_ms,
            refresh_epoch: acct.token_epoch,
            refresh_lock: Arc::new(AsyncMutex::new(())),
        });
    }

    /// Reconciles the in-memory pool with a full `srxd` hydration snapshot in incoming order
    /// without emitting `PoolSyncSink` echoes. Preserves synthetic `("local", "supervised-local")`
    /// and prunes removed accounts plus their stale thread/prefix pins.
    pub fn reconcile_hydrated_accounts(&self, accounts: &[srx_proto::LlmPoolHydrateAccountDto]) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut old_providers = std::mem::take(&mut inner.providers);
        let mut next_providers: BTreeMap<String, Vec<AccountSlot>> = BTreeMap::new();
        let mut seen_handles: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();

        for acct in accounts {
            let handle = AccountHandle(acct.handle_label.clone());
            if !seen_handles.insert((acct.provider.clone(), handle.0.clone())) {
                continue;
            }
            if !next_providers.contains_key(&acct.provider) && next_providers.len() >= MAX_PROVIDERS
            {
                continue;
            }
            let (auth_kind, trust_ring, state) = Self::parse_hydrated_slot_fields(acct);
            let existing = old_providers.get_mut(&acct.provider).and_then(|slots| {
                slots
                    .iter()
                    .position(|s| s.handle == handle)
                    .map(|idx| slots.remove(idx))
            });
            let slot = match existing {
                Some(mut s) => {
                    s.auth_kind = auth_kind;
                    s.trust_ring = trust_ring;
                    s.draining = acct.draining;
                    s.weight = acct.weight.max(1);
                    s.state = state;
                    s.consecutive_faults = acct.consecutive_faults;
                    s.retry_wall_ms = acct.retry_wall_ms;
                    s.refresh_epoch = acct.token_epoch;
                    s
                }
                None => AccountSlot {
                    handle,
                    auth_kind,
                    trust_ring,
                    draining: acct.draining,
                    weight: acct.weight.max(1),
                    active_requests: Arc::new(AtomicU32::new(0)),
                    state,
                    consecutive_faults: acct.consecutive_faults,
                    retry_wall_ms: acct.retry_wall_ms,
                    refresh_epoch: acct.token_epoch,
                    refresh_lock: Arc::new(AsyncMutex::new(())),
                },
            };
            let dst = next_providers.entry(acct.provider.clone()).or_default();
            if dst.len() < MAX_ACCOUNTS_PER_PROVIDER {
                dst.push(slot);
            }
        }

        // Keep synthetic ("local", "supervised-local") if present and not overridden.
        if let Some(local_slots) = old_providers.remove("local")
            && let Some(synth) = local_slots
                .into_iter()
                .find(|s| s.handle.0 == "supervised-local")
        {
            let dst = next_providers.entry("local".to_owned()).or_default();
            if !dst.iter().any(|s| s.handle.0 == "supervised-local")
                && dst.len() < MAX_ACCOUNTS_PER_PROVIDER
            {
                dst.push(synth);
            }
        }

        inner.providers = next_providers;
        let inner_ref = &mut *inner;
        let providers = &inner_ref.providers;
        let is_live = |prov: &str, handle: &AccountHandle| -> bool {
            providers
                .get(prov)
                .is_some_and(|slots| slots.iter().any(|s| &s.handle == handle))
        };
        inner_ref.thread_pins.retain(|(p, _), h| is_live(p, h));
        let live_thread_keys: std::collections::BTreeSet<(String, String)> =
            inner_ref.thread_pins.keys().cloned().collect();
        inner_ref
            .thread_pin_order
            .retain(|k| live_thread_keys.contains(k));
        inner_ref.sticky_pins.retain(|(p, _), h| is_live(p, h));
        let live_pin_keys: std::collections::BTreeSet<(String, BlobDigest)> =
            inner_ref.sticky_pins.keys().cloned().collect();
        inner_ref.pin_order.retain(|k| live_pin_keys.contains(k));
    }

    /// Returns live metadata for `(provider, handle)` so quota syncs do not clobber account state.
    pub fn account_sync_meta(
        &self,
        provider: &str,
        handle: &AccountHandle,
    ) -> Option<AccountSyncMeta> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let slot = inner
            .providers
            .get(provider)?
            .iter()
            .find(|s| &s.handle == handle)?;
        let sync = slot.to_sync_update(provider);
        Some(AccountSyncMeta {
            auth_kind: sync.auth_kind,
            trust_ring: slot.trust_ring,
            draining: slot.draining,
            weight: sync.weight,
            consecutive_faults: sync.consecutive_faults,
            retry_wall_ms: sync.retry_wall_ms,
            cooldown_until_ns: sync.cooldown_until_ns(),
            status: sync.status,
            reason_code: sync.reason_code,
        })
    }

    /// Marks an account as soft-cap `draining` (warm pinned threads finish; new threads fan out).
    pub fn set_account_draining(&self, handle: &AccountHandle, draining: bool) -> bool {
        let update = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            for (provider, slots) in &mut inner.providers {
                if let Some(slot) = slots.iter_mut().find(|s| &s.handle == handle) {
                    slot.draining = draining;
                    found = Some(slot.to_sync_update(provider));
                    break;
                }
            }
            found
        };
        let matched = update.is_some();
        self.emit_sync(update);
        matched
    }

    /// Resets a quarantined account to [`QuarantineState::Active`].
    pub async fn reset_account(&self, handle: &AccountHandle) -> bool {
        let now_ns = (self.now_ns_fn)();
        let update = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            let mut ledger_entry = None;
            for (provider, slots) in &mut inner.providers {
                if let Some(slot) = slots.iter_mut().find(|s| &s.handle == handle) {
                    slot.state = QuarantineState::Active;
                    slot.consecutive_faults = 0;
                    slot.retry_wall_ms = 0;
                    slot.draining = false;
                    let fp = slot.fingerprint(provider);
                    ledger_entry = Some(RotationDecisionRecord {
                        timestamp_ns: now_ns,
                        provider: provider.clone(),
                        thread_id: None,
                        from_account_fp: None,
                        to_account_fp: fp,
                        trigger: RotationTrigger::AccountReset,
                        trust_ring: slot.trust_ring,
                        cache_rebuild_expected: false,
                        note: "account reset to active".to_owned(),
                    });
                    found = Some(slot.to_sync_update(provider));
                    break;
                }
            }
            if let Some(entry) = ledger_entry {
                inner.record_rotation(entry);
            }
            found
        };
        let matched = update.is_some();
        self.emit_sync(update);
        matched
    }

    /// Resets an account matching canonical or legacy `derive_account_id` back to `Active`.
    pub async fn reset_account_by_id(&self, account_id: [u8; 16]) -> bool {
        let now_ns = (self.now_ns_fn)();
        let update = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            let mut ledger_entry = None;
            for (provider, slots) in &mut inner.providers {
                if let Some(slot) = slots.iter_mut().find(|s| {
                    s.canonical_id(provider) == account_id
                        || derive_account_id(&s.handle) == account_id
                }) {
                    slot.state = QuarantineState::Active;
                    slot.consecutive_faults = 0;
                    slot.retry_wall_ms = 0;
                    slot.draining = false;
                    let fp = slot.fingerprint(provider);
                    ledger_entry = Some(RotationDecisionRecord {
                        timestamp_ns: now_ns,
                        provider: provider.clone(),
                        thread_id: None,
                        from_account_fp: None,
                        to_account_fp: fp,
                        trigger: RotationTrigger::AccountReset,
                        trust_ring: slot.trust_ring,
                        cache_rebuild_expected: false,
                        note: "account reset by id".to_owned(),
                    });
                    found = Some(slot.to_sync_update(provider));
                    break;
                }
            }
            if let Some(entry) = ledger_entry {
                inner.record_rotation(entry);
            }
            found
        };
        let matched = update.is_some();
        self.emit_sync(update);
        matched
    }

    /// Selects an account pinned by `(provider, thread_id)` with `Draining` hysteresis and `TrustRing` checks.
    #[allow(clippy::too_many_arguments)]
    pub async fn select_for_thread(
        &self,
        provider: &str,
        thread_id: &str,
        strategy: RotationStrategy,
        prefix_hash: BlobDigest,
        required_ring: Option<TrustRing>,
        allow_local_downgrade: bool,
    ) -> Result<AccountLeaseGuard, LlmError> {
        let now_ns = (self.now_ns_fn)();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let pinned_handle = inner
            .thread_pins
            .get(&(provider.to_owned(), thread_id.to_owned()))
            .cloned();
        let rr = inner.rr_cursor;

        let (chosen_handle, active_counter, advance_rr, ledger_entry) = {
            let slots =
                inner
                    .providers
                    .get_mut(provider)
                    .ok_or_else(|| LlmError::PoolExhausted {
                        provider: provider.to_owned(),
                    })?;

            let mut displaced: Option<(String, TrustRing, RotationTrigger)> = None;
            if let Some(pin) = pinned_handle
                && let Some(slot) = slots.iter_mut().find(|s| s.handle == pin)
            {
                let ring_ok = required_ring.is_none_or(|req| {
                    req.allows_auto_rotation(slot.trust_ring, allow_local_downgrade)
                });
                if ring_ok && Self::is_selectable(slot, now_ns) {
                    // Warm pinned threads finish on draining accounts until 429/exhaustion.
                    let handle = slot.handle.clone();
                    let counter = Arc::clone(&slot.active_requests);
                    counter.fetch_add(1, Ordering::SeqCst);
                    return Ok(AccountLeaseGuard::new(handle, counter));
                }
                let trigger = match slot.state {
                    QuarantineState::Cooldown { .. } => RotationTrigger::RateLimited429,
                    QuarantineState::QuotaDepleted { .. } => RotationTrigger::QuotaDepleted,
                    QuarantineState::AuthExpired { .. } => RotationTrigger::AuthExpired,
                    QuarantineState::Quarantined { .. } => RotationTrigger::Quarantined,
                    QuarantineState::Active => RotationTrigger::ManualRotate,
                };
                displaced = Some((slot.fingerprint(provider), slot.trust_ring, trigger));
            }

            let origin_ring = displaced.as_ref().map(|(_, r, _)| *r).or(required_ring);
            let eligible_all: Vec<usize> = slots
                .iter_mut()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    if !Self::is_selectable(slot, now_ns) {
                        return None;
                    }
                    let ring_ok = origin_ring.is_none_or(|orig| {
                        orig.allows_auto_rotation(slot.trust_ring, allow_local_downgrade)
                    });
                    ring_ok.then_some(idx)
                })
                .collect();

            if eligible_all.is_empty() {
                return Err(LlmError::PoolExhausted {
                    provider: provider.to_owned(),
                });
            }

            let non_draining: Vec<usize> = eligible_all
                .iter()
                .copied()
                .filter(|idx| !slots[*idx].draining)
                .collect();
            let skipped_draining =
                !non_draining.is_empty() && non_draining.len() < eligible_all.len();
            let candidates = if non_draining.is_empty() {
                eligible_all
            } else {
                non_draining
            };

            let chosen_idx = pick_slot_index(slots, &candidates, strategy, rr);
            let chosen = slots[chosen_idx].handle.clone();
            let to_fp = slots[chosen_idx].fingerprint(provider);
            let to_ring = slots[chosen_idx].trust_ring;
            let counter = Arc::clone(&slots[chosen_idx].active_requests);
            counter.fetch_add(1, Ordering::SeqCst);

            let (from_fp, trigger, cache_rebuild, note) = match displaced {
                Some((prev_fp, _, trig)) => (
                    Some(prev_fp),
                    trig,
                    true,
                    format!("rotated thread pin on {trig:?}"),
                ),
                None if skipped_draining => (
                    None,
                    RotationTrigger::SoftCapDrain,
                    false,
                    "new thread fanned out past draining account".to_owned(),
                ),
                None => (
                    None,
                    RotationTrigger::InitialAssign,
                    false,
                    "initial thread pin".to_owned(),
                ),
            };
            let entry = RotationDecisionRecord {
                timestamp_ns: now_ns,
                provider: provider.to_owned(),
                thread_id: Some(thread_id.to_owned()),
                from_account_fp: from_fp,
                to_account_fp: to_fp,
                trigger,
                trust_ring: to_ring,
                cache_rebuild_expected: cache_rebuild,
                note,
            };
            (
                chosen,
                counter,
                strategy == RotationStrategy::WeightedTier,
                entry,
            )
        };

        if advance_rr {
            inner.rr_cursor = rr.wrapping_add(1);
        }
        inner.set_thread_pin(provider, thread_id, chosen_handle.clone());
        inner.set_prefix_pin(provider, prefix_hash, chosen_handle.clone());
        inner.record_rotation(ledger_entry);
        Ok(AccountLeaseGuard::new(chosen_handle, active_counter))
    }

    /// Manually pins `thread_id` to `handle` under `provider`.
    pub fn pin_thread_account(
        &self,
        provider: &str,
        thread_id: &str,
        handle: &AccountHandle,
    ) -> bool {
        let now_ns = (self.now_ns_fn)();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev_handle = inner
            .thread_pins
            .get(&(provider.to_owned(), thread_id.to_owned()))
            .cloned();
        let (to_fp, to_ring, from_fp) = {
            let Some(slots) = inner.providers.get(provider) else {
                return false;
            };
            let Some(target) = slots.iter().find(|s| &s.handle == handle) else {
                return false;
            };
            let from_fp = prev_handle
                .as_ref()
                .and_then(|p| slots.iter().find(|s| &s.handle == p))
                .map(|s| s.fingerprint(provider));
            (target.fingerprint(provider), target.trust_ring, from_fp)
        };
        let cache_rebuild = from_fp.as_deref().is_some_and(|f| f != to_fp);
        inner.set_thread_pin(provider, thread_id, handle.clone());
        inner.record_rotation(RotationDecisionRecord {
            timestamp_ns: now_ns,
            provider: provider.to_owned(),
            thread_id: Some(thread_id.to_owned()),
            from_account_fp: from_fp,
            to_account_fp: to_fp,
            trigger: RotationTrigger::ManualPin,
            trust_ring: to_ring,
            cache_rebuild_expected: cache_rebuild,
            note: "manual thread pin".to_owned(),
        });
        true
    }

    /// Rotates `thread_id` to another selectable account within the allowed [`TrustRing`].
    pub fn force_rotate_thread(
        &self,
        provider: &str,
        thread_id: &str,
        allow_local_downgrade: bool,
    ) -> Result<AccountHandle, LlmError> {
        let now_ns = (self.now_ns_fn)();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev_handle = inner
            .thread_pins
            .get(&(provider.to_owned(), thread_id.to_owned()))
            .cloned();
        let (chosen_handle, entry) = {
            let slots =
                inner
                    .providers
                    .get_mut(provider)
                    .ok_or_else(|| LlmError::PoolExhausted {
                        provider: provider.to_owned(),
                    })?;
            let origin = prev_handle
                .as_ref()
                .and_then(|p| slots.iter().find(|s| &s.handle == p))
                .map(|s| (s.fingerprint(provider), s.trust_ring));
            let next_idx = slots.iter_mut().enumerate().find_map(|(idx, slot)| {
                if prev_handle.as_ref() == Some(&slot.handle) {
                    return None;
                }
                if !Self::is_selectable(slot, now_ns) {
                    return None;
                }
                let ring_ok = origin.as_ref().is_none_or(|(_, r)| {
                    r.allows_auto_rotation(slot.trust_ring, allow_local_downgrade)
                });
                ring_ok.then_some(idx)
            });
            let Some(idx) = next_idx else {
                return Err(LlmError::PoolExhausted {
                    provider: provider.to_owned(),
                });
            };
            let handle = slots[idx].handle.clone();
            let entry = RotationDecisionRecord {
                timestamp_ns: now_ns,
                provider: provider.to_owned(),
                thread_id: Some(thread_id.to_owned()),
                from_account_fp: origin.map(|(fp, _)| fp),
                to_account_fp: slots[idx].fingerprint(provider),
                trigger: RotationTrigger::ManualRotate,
                trust_ring: slots[idx].trust_ring,
                cache_rebuild_expected: true,
                note: "manual force rotate".to_owned(),
            };
            (handle, entry)
        };
        inner.set_thread_pin(provider, thread_id, chosen_handle.clone());
        inner.record_rotation(entry);
        Ok(chosen_handle)
    }

    /// Returns a snapshot of the bounded 256-entry rotation ledger (oldest first).
    pub fn rotation_ledger(&self) -> Vec<RotationDecisionRecord> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.rotation_ledger.iter().cloned().collect()
    }

    /// Increments `quota_header_parse_fallback_total` by `count`.
    pub fn record_quota_header_parse_fallbacks(&self, count: u64) {
        if count == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.telemetry.quota_header_parse_fallback_total = inner
            .telemetry
            .quota_header_parse_fallback_total
            .saturating_add(count);
    }

    /// Increments `quota_header_parse_fallback_total` when a provider header falls back to local estimation.
    pub fn record_quota_header_parse_fallback(&self) {
        self.record_quota_header_parse_fallbacks(1);
    }

    /// Returns a snapshot of the 3 AM rotation and quota telemetry counters.
    pub fn telemetry_snapshot(&self) -> PoolTelemetrySnapshot {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.telemetry
    }

    /// Returns the total number of completed single-flight refreshes.
    pub fn refresh_count(&self) -> u64 {
        self.total_refreshes.load(Ordering::SeqCst)
    }

    /// Returns the current [`QuarantineState`] of `handle`, if registered.
    pub async fn state_of(&self, handle: &AccountHandle) -> Option<QuarantineState> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for slots in inner.providers.values() {
            if let Some(slot) = slots.iter().find(|s| &s.handle == handle) {
                return Some(slot.state);
            }
        }
        None
    }

    /// Returns the count of retained sticky-cache pins (bounded by [`MAX_STICKY_PINS`]).
    pub fn sticky_pin_count(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sticky_pins.len()
    }

    fn is_selectable(slot: &mut AccountSlot, now_ns: i64) -> bool {
        match slot.state {
            QuarantineState::Active => true,
            QuarantineState::Cooldown { until_ns, .. }
            | QuarantineState::QuotaDepleted { until_ns, .. } => {
                if now_ns >= until_ns {
                    slot.state = QuarantineState::Active;
                    true
                } else {
                    false
                }
            }
            QuarantineState::AuthExpired { .. } | QuarantineState::Quarantined { .. } => false,
        }
    }

    fn deterministic_jitter_ms(account: &AccountHandle, attempt: u8) -> u64 {
        let mut acc: u64 = 17;
        for b in account.0.as_bytes() {
            acc = acc.wrapping_mul(31).wrapping_add(u64::from(*b));
        }
        acc.wrapping_add(u64::from(attempt)) % 250
    }
}

#[async_trait]
impl CredentialPool for StickyCredentialPool {
    async fn select(
        &self,
        provider: &str,
        strategy: RotationStrategy,
        prefix_hash: BlobDigest,
    ) -> Result<AccountLeaseGuard, LlmError> {
        let now_ns = (self.now_ns_fn)();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let pinned = if strategy == RotationStrategy::StickyCache {
            inner
                .sticky_pins
                .get(&(provider.to_owned(), prefix_hash))
                .cloned()
        } else {
            None
        };

        let rr = inner.rr_cursor;
        let slots = inner
            .providers
            .get_mut(provider)
            .ok_or_else(|| LlmError::PoolExhausted {
                provider: provider.to_owned(),
            })?;

        if let Some(pin) = pinned
            && let Some(slot) = slots.iter_mut().find(|s| s.handle == pin)
            && Self::is_selectable(slot, now_ns)
        {
            slot.active_requests.fetch_add(1, Ordering::SeqCst);
            return Ok(AccountLeaseGuard::new(
                slot.handle.clone(),
                Arc::clone(&slot.active_requests),
            ));
        }

        let healthy_indices: Vec<usize> = slots
            .iter_mut()
            .enumerate()
            .filter_map(|(idx, slot)| Self::is_selectable(slot, now_ns).then_some(idx))
            .collect();

        if healthy_indices.is_empty() {
            return Err(LlmError::PoolExhausted {
                provider: provider.to_owned(),
            });
        }

        let chosen_idx = pick_slot_index(slots, &healthy_indices, strategy, rr);

        let chosen = slots[chosen_idx].handle.clone();
        let active_counter = Arc::clone(&slots[chosen_idx].active_requests);
        active_counter.fetch_add(1, Ordering::SeqCst);

        if strategy == RotationStrategy::WeightedTier {
            inner.rr_cursor = rr.wrapping_add(1);
        }
        if strategy == RotationStrategy::StickyCache {
            inner.set_prefix_pin(provider, prefix_hash, chosen.clone());
        }
        Ok(AccountLeaseGuard::new(chosen, active_counter))
    }

    async fn report_status(
        &self,
        account: &AccountHandle,
        http_status: u16,
        retry_after_ms: Option<u64>,
    ) -> QuarantineState {
        let now_ns = (self.now_ns_fn)();
        let (state_out, sync_update) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = (QuarantineState::Quarantined { reason_code: 404 }, None);
            for (provider, slots) in &mut inner.providers {
                let Some(slot) = slots.iter_mut().find(|s| &s.handle == account) else {
                    continue;
                };
                // Only explicit reset_account clears quarantine (V-LLM-03).
                if matches!(slot.state, QuarantineState::Quarantined { .. }) {
                    out = (slot.state, None);
                    break;
                }
                let prev = slot.state;
                let mut should_sync = false;
                match http_status {
                    200..=299 => {
                        if matches!(
                            slot.state,
                            QuarantineState::AuthExpired {
                                refresh_in_flight: true
                            }
                        ) {
                            out = (slot.state, None);
                            break;
                        }
                        if prev != QuarantineState::Active || slot.consecutive_faults > 0 {
                            should_sync = true;
                        }
                        slot.state = QuarantineState::Active;
                        slot.consecutive_faults = 0;
                        slot.retry_wall_ms = 0;
                    }
                    402 => {
                        slot.state = QuarantineState::Quarantined { reason_code: 402 };
                        should_sync = true;
                    }
                    401 => {
                        // A stale-token `401` during an in-flight OAuth refresh must not reset
                        // the slot. Otherwise `refresh_once` discards the completed refresh
                        // result (V-LLM-01).
                        if matches!(slot.auth_kind, AuthKind::OAuth)
                            && matches!(
                                slot.state,
                                QuarantineState::AuthExpired {
                                    refresh_in_flight: true
                                }
                            )
                        {
                            out = (slot.state, None);
                            break;
                        }
                        slot.state = match slot.auth_kind {
                            AuthKind::StaticApiKey => {
                                QuarantineState::Quarantined { reason_code: 401 }
                            }
                            AuthKind::OAuth => QuarantineState::AuthExpired {
                                refresh_in_flight: false,
                            },
                        };
                        should_sync = true;
                    }
                    403 => {
                        slot.state = QuarantineState::Quarantined { reason_code: 403 };
                        should_sync = true;
                    }
                    429 | 529 => {
                        let next_faults = slot.consecutive_faults.saturating_add(1);
                        let base_delay = retry_after_ms.unwrap_or(1_000);
                        let jitter = Self::deterministic_jitter_ms(account, next_faults);
                        let delay_ms = base_delay.saturating_add(jitter);
                        let next_wall = slot.retry_wall_ms.saturating_add(delay_ms);

                        slot.consecutive_faults = next_faults;
                        slot.retry_wall_ms = next_wall;

                        if next_faults >= MAX_CONSECUTIVE_FAULTS
                            || next_faults >= MAX_RETRY_ATTEMPTS
                            || next_wall > MAX_RETRY_WALL_MS
                        {
                            slot.state = QuarantineState::Quarantined {
                                reason_code: http_status,
                            };
                        } else {
                            let delay_ns = i64::try_from(delay_ms)
                                .unwrap_or(i64::MAX)
                                .saturating_mul(1_000_000);
                            let until_ns = now_ns.saturating_add(delay_ns);
                            slot.state = QuarantineState::Cooldown {
                                until_ns,
                                retry_count: next_faults,
                            };
                        }
                        should_sync = true;
                    }
                    _ => {}
                }
                let sync = should_sync.then(|| slot.to_sync_update(provider));
                out = (slot.state, sync);
                break;
            }
            out
        };
        self.emit_sync(sync_update);
        state_out
    }

    async fn report_quota_window_exhausted(
        &self,
        account: &AccountHandle,
        window: QuotaWindowKind,
        reset_after_ms: u64,
    ) -> QuarantineState {
        let now_ns = (self.now_ns_fn)();
        let clamped_ms = reset_after_ms.clamp(1, MAX_QUOTA_WINDOW_MS);
        let delay_ns = i64::try_from(clamped_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        let until_ns = now_ns.saturating_add(delay_ns);

        let (state_out, sync_update) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = (QuarantineState::Quarantined { reason_code: 404 }, None);
            for (provider, slots) in &mut inner.providers {
                let Some(slot) = slots.iter_mut().find(|s| &s.handle == account) else {
                    continue;
                };
                // Only explicit reset_account clears quarantine (V-LLM-03), and quota
                // depletion must not overwrite an expired/in-flight OAuth refresh state.
                if matches!(
                    slot.state,
                    QuarantineState::Quarantined { .. } | QuarantineState::AuthExpired { .. }
                ) {
                    out = (slot.state, None);
                    break;
                }
                // Rolling-window exhaustion never increments `consecutive_faults`
                // and never trips permanent quarantine (`ADR-0014`).
                slot.state = QuarantineState::QuotaDepleted { until_ns, window };
                let sync = Some(slot.to_sync_update(provider));
                out = (slot.state, sync);
                break;
            }
            out
        };
        self.emit_sync(sync_update);
        state_out
    }

    async fn refresh_once(&self, account: &AccountHandle) -> Result<(), LlmError> {
        let (provider_name, refresh_lock, observed_epoch) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            for (provider, slots) in &inner.providers {
                if let Some(slot) = slots.iter().find(|s| &s.handle == account) {
                    if let QuarantineState::Quarantined { reason_code } = slot.state {
                        return quarantine_error(reason_code, provider);
                    }
                    if slot.auth_kind == AuthKind::StaticApiKey {
                        return Err(LlmError::PermissionDenied { status: 401 });
                    }
                    found = Some((
                        provider.clone(),
                        Arc::clone(&slot.refresh_lock),
                        slot.refresh_epoch,
                    ));
                    break;
                }
            }
            found.ok_or_else(|| LlmError::PoolExhausted {
                provider: "unknown".to_owned(),
            })?
        };

        // Serialize concurrent refresh callers per account handle (V-LLM-01).
        let _single_flight = refresh_lock.lock().await;
        {
            let now_ns = (self.now_ns_fn)();
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for slots in inner.providers.values_mut() {
                if let Some(slot) = slots.iter_mut().find(|s| &s.handle == account) {
                    if let QuarantineState::Quarantined { reason_code } = slot.state {
                        return quarantine_error(reason_code, &provider_name);
                    }
                    if slot.auth_kind == AuthKind::StaticApiKey {
                        return Err(LlmError::PermissionDenied { status: 401 });
                    }
                    if let QuarantineState::Cooldown { until_ns, .. }
                    | QuarantineState::QuotaDepleted { until_ns, .. } = slot.state
                        && now_ns < until_ns
                    {
                        let retry_after_ms =
                            ((until_ns.saturating_sub(now_ns) as u128).saturating_add(999_999)
                                / 1_000_000)
                                .min(u128::from(u64::MAX)) as u64;
                        return Err(LlmError::RateLimited { retry_after_ms });
                    }
                    if slot.refresh_epoch > observed_epoch && slot.state == QuarantineState::Active
                    {
                        return Ok(());
                    }
                    slot.state = QuarantineState::AuthExpired {
                        refresh_in_flight: true,
                    };
                    break;
                }
            }
        }

        let mut guard = RefreshInFlightGuard {
            inner: &self.inner,
            account,
            armed: true,
        };
        let mut timed_out = false;
        let result = match tokio::time::timeout(
            Duration::from_millis(DEFAULT_REFRESH_TIMEOUT_MS),
            self.refresher.refresh(account),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                timed_out = true;
                Err(LlmError::TransportFailed {
                    detail: "token refresh timed out".to_owned(),
                })
            }
        };
        if matches!(&result, Err(LlmError::TransportFailed { detail }) if detail.contains("timed out"))
        {
            timed_out = true;
        }
        guard.armed = false;

        let (final_res, sync_update) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if timed_out {
                inner.telemetry.oauth_refresh_timeout_total = inner
                    .telemetry
                    .oauth_refresh_timeout_total
                    .saturating_add(1);
            }
            let mut sync = None;
            let mut early_err = None;
            for (provider, slots) in &mut inner.providers {
                if let Some(slot) = slots.iter_mut().find(|s| &s.handle == account) {
                    if let QuarantineState::Quarantined { reason_code } = slot.state {
                        early_err = Some(quarantine_error(reason_code, provider));
                        break;
                    }
                    if !matches!(
                        slot.state,
                        QuarantineState::AuthExpired {
                            refresh_in_flight: true
                        }
                    ) {
                        break;
                    }
                    match &result {
                        Ok(()) => {
                            slot.state = QuarantineState::Active;
                            slot.consecutive_faults = 0;
                            slot.retry_wall_ms = 0;
                            slot.refresh_epoch = slot.refresh_epoch.saturating_add(1);
                            self.total_refreshes.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => {
                            slot.state = QuarantineState::Quarantined { reason_code: 401 };
                        }
                    }
                    sync = Some(slot.to_sync_update(provider));
                    break;
                }
            }
            (early_err.unwrap_or(result), sync)
        };
        self.emit_sync(sync_update);
        final_res
    }
}

fn quarantine_error(reason_code: u16, provider_name: &str) -> Result<(), LlmError> {
    match reason_code {
        402 => Err(LlmError::BillingExhausted),
        401 | 403 => Err(LlmError::PermissionDenied {
            status: reason_code,
        }),
        _ => Err(LlmError::PoolExhausted {
            provider: provider_name.to_owned(),
        }),
    }
}

fn pick_slot_index(
    slots: &[AccountSlot],
    healthy_indices: &[usize],
    strategy: RotationStrategy,
    rr: usize,
) -> usize {
    match strategy {
        RotationStrategy::StickyCache | RotationStrategy::FillFirst => healthy_indices[0],
        RotationStrategy::LeastLoaded => healthy_indices
            .iter()
            .copied()
            .min_by_key(|idx| slots[*idx].active_requests.load(Ordering::SeqCst))
            .unwrap_or(healthy_indices[0]),
        RotationStrategy::WeightedTier => {
            let total_weight: usize = healthy_indices.iter().fold(0usize, |acc, idx| {
                acc.saturating_add(slots[*idx].weight as usize)
            });
            let target = rr % total_weight.max(1);
            let mut cursor = 0usize;
            let mut picked = healthy_indices[0];
            for &idx in healthy_indices {
                cursor = cursor.saturating_add(slots[idx].weight as usize);
                if target < cursor {
                    picked = idx;
                    break;
                }
            }
            picked
        }
    }
}

fn system_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::sync::atomic::AtomicI64;

    struct CountRefresher(AtomicU64);

    #[async_trait]
    impl TokenRefresher for CountRefresher {
        async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn quota_exhausted_never_clears_quarantine_or_auth_expired() {
        let now = Arc::new(AtomicI64::new(1_000_000_000));
        let now_c = Arc::clone(&now);
        let refresher = Arc::new(CountRefresher(AtomicU64::new(0)));
        let pool = StickyCredentialPool::with_clock(
            refresher,
            Arc::new(move || now_c.load(Ordering::SeqCst)),
        );
        let q_acct = AccountHandle("acct-q".to_owned());
        let auth_acct = AccountHandle("acct-auth".to_owned());
        pool.add_account("openai", q_acct.clone(), 1).await;
        pool.add_account("openai", auth_acct.clone(), 1).await;

        assert_eq!(
            pool.report_status(&q_acct, 402, None).await,
            QuarantineState::Quarantined { reason_code: 402 }
        );
        assert_eq!(
            pool.report_quota_window_exhausted(&q_acct, QuotaWindowKind::Burst, 1)
                .await,
            QuarantineState::Quarantined { reason_code: 402 }
        );

        assert_eq!(
            pool.report_status(&auth_acct, 401, None).await,
            QuarantineState::AuthExpired {
                refresh_in_flight: false,
            }
        );
        assert_eq!(
            pool.report_quota_window_exhausted(&auth_acct, QuotaWindowKind::Rolling5h, 1)
                .await,
            QuarantineState::AuthExpired {
                refresh_in_flight: false,
            }
        );
    }

    #[tokio::test]
    async fn refresh_once_preserves_quota_depleted_and_rejects_static_api_key() {
        let now = Arc::new(AtomicI64::new(1_000_000_000));
        let now_c = Arc::clone(&now);
        let refresher = Arc::new(CountRefresher(AtomicU64::new(0)));
        let pool = StickyCredentialPool::with_clock(
            refresher.clone(),
            Arc::new(move || now_c.load(Ordering::SeqCst)),
        );
        let oauth = AccountHandle("oauth-1".to_owned());
        let static_key = AccountHandle("static-1".to_owned());
        pool.add_account_with_kind("openai", oauth.clone(), 1, AuthKind::OAuth)
            .await;
        pool.add_account_with_kind("openai", static_key.clone(), 1, AuthKind::StaticApiKey)
            .await;

        let _ = pool
            .report_quota_window_exhausted(&oauth, QuotaWindowKind::Rolling5h, 60_000)
            .await;
        assert!(matches!(
            pool.refresh_once(&oauth).await,
            Err(LlmError::RateLimited {
                retry_after_ms: 60_000
            })
        ));
        assert!(matches!(
            pool.state_of(&oauth).await,
            Some(QuarantineState::QuotaDepleted { .. })
        ));

        assert!(matches!(
            pool.refresh_once(&static_key).await,
            Err(LlmError::PermissionDenied { status: 401 })
        ));
        assert_eq!(
            pool.state_of(&static_key).await,
            Some(QuarantineState::Active)
        );
        assert_eq!(refresher.0.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn add_account_rejects_empty_untrimmed_control_and_bidi_ids() {
        let refresher = Arc::new(CountRefresher(AtomicU64::new(0)));
        let pool = StickyCredentialPool::new(refresher);
        for (prov, handle) in [
            ("", "ok"),
            (" openai", "ok"),
            ("openai\n", "ok"),
            ("openai", ""),
            ("openai", " ok"),
            ("openai", "bad\u{202E}id"),
            ("openai", "bad\u{200B}id"),
        ] {
            let h = AccountHandle(handle.to_owned());
            pool.add_account(prov, h.clone(), 1).await;
            assert_eq!(pool.state_of(&h).await, None);
        }
    }
}
