//! Sticky-cache credential pool with single-flight OAuth refresh (`V-LLM-01..04`).

use crate::{
    AccountHandle, AccountLeaseGuard, AuthKind, BlobDigest, CredentialPool, LlmError,
    MAX_QUOTA_WINDOW_MS, QuarantineState, QuotaWindowKind, RotationStrategy,
};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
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
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
}

/// Sync snapshot emitted whenever an account transitions state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSyncUpdate {
    pub account_id: [u8; 16],
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: AuthKind,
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

    /// Extracts optional `cooldown_until_ns` when in [`QuarantineState::Cooldown`] or [`QuarantineState::QuotaDepleted`].
    pub const fn cooldown_until_ns(&self) -> Option<i64> {
        match self.status {
            QuarantineState::Cooldown { until_ns, .. }
            | QuarantineState::QuotaDepleted { until_ns, .. } => Some(until_ns),
            _ => None,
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
    weight: u32,
    active_requests: Arc<AtomicU32>,
    state: QuarantineState,
    consecutive_faults: u8,
    retry_wall_ms: u64,
    refresh_epoch: u64,
    refresh_lock: Arc<AsyncMutex<()>>,
}

impl AccountSlot {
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
        PoolSyncUpdate {
            account_id: derive_account_id(&self.handle),
            provider: provider.to_owned(),
            handle_label: self.handle.0.clone(),
            auth_kind: self.auth_kind,
            status: self.state,
            reason_code,
            consecutive_faults: self.consecutive_faults,
            retry_wall_ms: self.retry_wall_ms,
            weight: self.weight,
        }
    }
}

struct PoolInner {
    providers: BTreeMap<String, Vec<AccountSlot>>,
    sticky_pins: BTreeMap<(String, BlobDigest), AccountHandle>,
    pin_order: VecDeque<(String, BlobDigest)>,
    rr_cursor: usize,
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
            return;
        }
        if slots.len() >= MAX_ACCOUNTS_PER_PROVIDER {
            return;
        }
        slots.push(AccountSlot {
            handle,
            auth_kind,
            weight: weight.max(1),
            active_requests: Arc::new(AtomicU32::new(0)),
            state: QuarantineState::Active,
            consecutive_faults: 0,
            retry_wall_ms: 0,
            refresh_epoch: 0,
            refresh_lock: Arc::new(AsyncMutex::new(())),
        });
    }

    /// Resets a quarantined account to [`QuarantineState::Active`].
    pub async fn reset_account(&self, handle: &AccountHandle) -> bool {
        let update = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            for (provider, slots) in &mut inner.providers {
                if let Some(slot) = slots.iter_mut().find(|s| &s.handle == handle) {
                    slot.state = QuarantineState::Active;
                    slot.consecutive_faults = 0;
                    slot.retry_wall_ms = 0;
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

    /// Resets an account matching `sha256(handle.0)[..16] == account_id` back to `Active`.
    pub async fn reset_account_by_id(&self, account_id: [u8; 16]) -> bool {
        let update = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            for (provider, slots) in &mut inner.providers {
                if let Some(slot) = slots
                    .iter_mut()
                    .find(|s| derive_account_id(&s.handle) == account_id)
                {
                    slot.state = QuarantineState::Active;
                    slot.consecutive_faults = 0;
                    slot.retry_wall_ms = 0;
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

        let chosen_idx = match strategy {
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
                for idx in healthy_indices {
                    cursor = cursor.saturating_add(slots[idx].weight as usize);
                    if target < cursor {
                        picked = idx;
                        break;
                    }
                }
                picked
            }
        };

        let chosen = slots[chosen_idx].handle.clone();
        let active_counter = Arc::clone(&slots[chosen_idx].active_requests);
        active_counter.fetch_add(1, Ordering::SeqCst);

        if strategy == RotationStrategy::WeightedTier {
            inner.rr_cursor = rr.wrapping_add(1);
        }
        if strategy == RotationStrategy::StickyCache {
            let key = (provider.to_owned(), prefix_hash);
            if !inner.sticky_pins.contains_key(&key) {
                while inner.sticky_pins.len() >= MAX_STICKY_PINS {
                    if let Some(oldest) = inner.pin_order.pop_front() {
                        inner.sticky_pins.remove(&oldest);
                    } else {
                        break;
                    }
                }
                inner.pin_order.push_back(key.clone());
            }
            inner.sticky_pins.insert(key, chosen.clone());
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
        let result = tokio::time::timeout(
            Duration::from_millis(DEFAULT_REFRESH_TIMEOUT_MS),
            self.refresher.refresh(account),
        )
        .await
        .unwrap_or_else(|_| {
            Err(LlmError::TransportFailed {
                detail: "token refresh timed out".to_owned(),
            })
        });
        guard.armed = false;

        let (final_res, sync_update) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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
