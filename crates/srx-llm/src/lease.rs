//! Local zero-RPC anti-burst spend-lease ledger (`CUJ 2`, `design/enterprise.md`).

use crate::quota::system_now_ns;
use crate::router::estimate_cost_micros_for_provider;
use crate::types::{LlmError, ModelCatalog};
use srx_proto::{SPEND_LEASE_V1_SCHEMA_VER, SpendLeaseV1};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Permitted clock-skew window for `SpendLeaseV1.issued_ns` (`60 s`).
const SPEND_LEASE_CLOCK_SKEW_NS: i64 = 60_000_000_000;
/// Maximum permitted TTL for a single `SpendLeaseV1` (`7 days`, matching `srx-policy`).
const MAX_SPEND_LEASE_TTL_NS: i64 = 7 * 24 * 3600 * 1_000_000_000;
/// Maximum concurrent in-flight reservation legs tracked in one ledger.
const MAX_ACTIVE_RESERVATIONS: usize = 4_096;

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

fn is_safe_lease_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_invisible(c))
}

/// Persistence boundary for `spend_reservations` without coupling `srx-llm` to `srx-store`.
pub trait SpendReservationSink: Send + Sync + 'static {
    #[allow(clippy::too_many_arguments)]
    fn reserve(
        &self,
        leg_id: &str,
        lease_id: &str,
        request_id: &str,
        target_id: &str,
        reserved_micro_usd: u64,
        expires_ns: i64,
        now_ns: i64,
    ) -> Result<(), String>;

    fn settle(
        &self,
        leg_id: &str,
        settled_micro_usd: u64,
        settled_estimated: bool,
        now_ns: i64,
    ) -> Result<(), String>;

    fn release(&self, leg_id: &str, now_ns: i64) -> Result<(), String>;
}

/// Point-in-time accounting summary for a [`SpendLeaseLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendLeaseSnapshot {
    pub lease_id: String,
    pub org_scope: String,
    pub cost_center: Option<String>,
    pub principal_scope: String,
    pub budget_micro_usd: u64,
    pub settled_micro_usd: u64,
    pub reserved_micro_usd: u64,
    pub remaining_micro_usd: u64,
    pub expires_ns: i64,
    pub allow_local_fallback: bool,
}

#[derive(Debug)]
struct SpendLedgerState {
    settled_micro_usd: u64,
    active: BTreeMap<String, u64>,
}

/// Upper-bound request cost estimate in micro-USD for pre-flight spend reservation.
pub fn estimate_max_request_cost_micros(
    catalog: &dyn ModelCatalog,
    provider: &str,
    model_id: &str,
    messages_json_bytes: usize,
    max_output_tokens: u32,
) -> Result<u64, LlmError> {
    let Some((in_micros, out_micros)) = catalog.price_micros_per_mtok(model_id) else {
        return Err(LlmError::SpendLeasePricingUnknown {
            model_id: model_id.to_owned(),
        });
    };
    let est_input_tokens =
        u32::try_from((messages_json_bytes as u64).div_ceil(4).max(1)).unwrap_or(u32::MAX);
    let raw = estimate_cost_micros_for_provider(
        catalog,
        provider,
        model_id,
        est_input_tokens,
        0,
        0,
        max_output_tokens,
    );
    let priced = in_micros > 0 || (out_micros > 0 && max_output_tokens > 0);
    Ok(if priced { raw.max(1) } else { raw })
}

pub(crate) fn hex_lower_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Process-local anti-burst spend ledger backed by an optional [`SpendReservationSink`].
pub struct SpendLeaseLedger {
    lease: SpendLeaseV1,
    sink: Option<Arc<dyn SpendReservationSink>>,
    state: Mutex<SpendLedgerState>,
}

impl std::fmt::Debug for SpendLeaseLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.snapshot();
        f.debug_struct("SpendLeaseLedger")
            .field("lease_id", &snap.lease_id)
            .field("budget_micro_usd", &snap.budget_micro_usd)
            .field("settled_micro_usd", &snap.settled_micro_usd)
            .field("reserved_micro_usd", &snap.reserved_micro_usd)
            .field("remaining_micro_usd", &snap.remaining_micro_usd)
            .field("allow_local_fallback", &snap.allow_local_fallback)
            .finish()
    }
}

impl SpendLeaseLedger {
    /// Creates a ledger for a caller-verified [`SpendLeaseV1`] and persisted prior spend.
    pub fn new(lease: SpendLeaseV1, initial_spent_micro_usd: u64) -> Result<Self, LlmError> {
        if lease.schema_ver != SPEND_LEASE_V1_SCHEMA_VER {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: format!("SpendLeaseV1 schema_ver must equal {SPEND_LEASE_V1_SCHEMA_VER}"),
            });
        }
        if !is_safe_lease_ident(&lease.lease_id) {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: "lease_id must be a non-empty safe identifier".to_owned(),
            });
        }
        if lease.budget_micro_usd == 0 {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: "budget_micro_usd must be greater than zero".to_owned(),
            });
        }
        let Some(ttl_ns) = lease.expires_ns.checked_sub(lease.issued_ns) else {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: "lease TTL overflow".to_owned(),
            });
        };
        if lease.issued_ns <= 0 || ttl_ns <= 0 || ttl_ns > MAX_SPEND_LEASE_TTL_NS {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: "expires_ns must exceed positive issued_ns within 7-day TTL".to_owned(),
            });
        }
        if let Some(max_req) = lease.max_request_micro_usd
            && (max_req == 0 || max_req > lease.budget_micro_usd)
        {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: "max_request_micro_usd must be in 1..=budget_micro_usd".to_owned(),
            });
        }
        Ok(Self {
            lease,
            sink: None,
            state: Mutex::new(SpendLedgerState {
                settled_micro_usd: initial_spent_micro_usd,
                active: BTreeMap::new(),
            }),
        })
    }

    /// Attaches an optional durability sink for `spend_reservations`.
    pub fn with_sink(mut self, sink: Arc<dyn SpendReservationSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Returns the active [`SpendLeaseV1`].
    pub fn lease(&self) -> &SpendLeaseV1 {
        &self.lease
    }

    /// Returns whether policy allows fallback to free local slots after a cap trip.
    pub fn allow_local_fallback(&self) -> bool {
        self.lease.allow_local_fallback
    }

    /// Returns the current settled, reserved, and remaining balance snapshot.
    pub fn snapshot(&self) -> SpendLeaseSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let reserved = st.active.values().copied().fold(0u64, u64::saturating_add);
        let committed = st.settled_micro_usd.saturating_add(reserved);
        let remaining = self.lease.budget_micro_usd.saturating_sub(committed);
        SpendLeaseSnapshot {
            lease_id: self.lease.lease_id.clone(),
            org_scope: self.lease.org_scope.clone(),
            cost_center: self.lease.cost_center.clone(),
            principal_scope: self.lease.principal_scope.clone(),
            budget_micro_usd: self.lease.budget_micro_usd,
            settled_micro_usd: st.settled_micro_usd,
            reserved_micro_usd: reserved,
            remaining_micro_usd: remaining,
            expires_ns: self.lease.expires_ns,
            allow_local_fallback: self.lease.allow_local_fallback,
        }
    }

    /// Atomically reserves `estimated_micro_usd` against the remaining lease budget.
    pub fn reserve(
        self: &Arc<Self>,
        leg_id: &str,
        request_id: &str,
        target_id: &str,
        estimated_micro_usd: u64,
        now_ns: i64,
    ) -> Result<SpendReservationGuard, LlmError> {
        if !is_safe_lease_ident(leg_id)
            || !is_safe_lease_ident(request_id)
            || !is_safe_lease_ident(target_id)
        {
            return Err(LlmError::SpendLeaseStoreFailed {
                detail: "leg_id, request_id, and target_id must be non-empty safe identifiers"
                    .to_owned(),
            });
        }
        if now_ns <= 0
            || now_ns > self.lease.expires_ns
            || now_ns
                < self
                    .lease
                    .issued_ns
                    .saturating_sub(SPEND_LEASE_CLOCK_SKEW_NS)
        {
            return Err(LlmError::SpendLeaseExpired {
                lease_id: self.lease.lease_id.clone(),
                expires_ns: self.lease.expires_ns,
            });
        }
        if let Some(max_req) = self.lease.max_request_micro_usd
            && estimated_micro_usd > max_req
        {
            return Err(LlmError::SpendLeaseExceeded {
                lease_id: self.lease.lease_id.clone(),
                requested_micro_usd: estimated_micro_usd,
                remaining_micro_usd: max_req,
            });
        }
        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| LlmError::SpendLeaseStoreFailed {
                    detail: "spend lease mutex poisoned".to_owned(),
                })?;
            let reserved_sum = st.active.values().copied().fold(0u64, u64::saturating_add);
            let committed = st.settled_micro_usd.saturating_add(reserved_sum);
            let remaining = self.lease.budget_micro_usd.saturating_sub(committed);
            if remaining == 0 || estimated_micro_usd > remaining {
                return Err(LlmError::SpendLeaseExceeded {
                    lease_id: self.lease.lease_id.clone(),
                    requested_micro_usd: estimated_micro_usd,
                    remaining_micro_usd: remaining,
                });
            }
            if st.active.len() >= MAX_ACTIVE_RESERVATIONS {
                return Err(LlmError::SpendLeaseStoreFailed {
                    detail: format!(
                        "active spend reservations reached {MAX_ACTIVE_RESERVATIONS} cap"
                    ),
                });
            }
            if st.active.contains_key(leg_id) {
                return Err(LlmError::SpendLeaseStoreFailed {
                    detail: format!("duplicate active reservation leg '{leg_id}'"),
                });
            }
            st.active.insert(leg_id.to_owned(), estimated_micro_usd);
        }
        if let Some(sink) = &self.sink
            && let Err(detail) = sink.reserve(
                leg_id,
                &self.lease.lease_id,
                request_id,
                target_id,
                estimated_micro_usd,
                self.lease.expires_ns,
                now_ns,
            )
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active.remove(leg_id);
            return Err(LlmError::SpendLeaseStoreFailed { detail });
        }
        Ok(SpendReservationGuard {
            ledger: Arc::clone(self),
            leg_id: leg_id.to_owned(),
            finalized: false,
        })
    }
}

/// RAII reservation guard that auto-releases uncommitted spend legs on drop.
pub struct SpendReservationGuard {
    ledger: Arc<SpendLeaseLedger>,
    leg_id: String,
    finalized: bool,
}

impl SpendReservationGuard {
    /// Returns the active reservation leg identifier.
    pub fn leg_id(&self) -> &str {
        &self.leg_id
    }

    /// Commits actual usage for this reservation leg and updates the sink if attached.
    pub fn settle(
        mut self,
        actual_micro_usd: u64,
        settled_estimated: bool,
        now_ns: i64,
    ) -> Result<(), LlmError> {
        self.finalized = true;
        {
            let mut st = self
                .ledger
                .state
                .lock()
                .map_err(|_| LlmError::SpendLeaseStoreFailed {
                    detail: "spend lease mutex poisoned".to_owned(),
                })?;
            st.active.remove(&self.leg_id);
            st.settled_micro_usd = st.settled_micro_usd.saturating_add(actual_micro_usd);
        }
        if let Some(sink) = &self.ledger.sink {
            sink.settle(&self.leg_id, actual_micro_usd, settled_estimated, now_ns)
                .map_err(|detail| LlmError::SpendLeaseStoreFailed { detail })?;
        }
        Ok(())
    }

    /// Explicitly releases this reservation leg without charging the lease budget.
    pub fn release(mut self, now_ns: i64) -> Result<(), LlmError> {
        self.finalized = true;
        {
            let mut st = self
                .ledger
                .state
                .lock()
                .map_err(|_| LlmError::SpendLeaseStoreFailed {
                    detail: "spend lease mutex poisoned".to_owned(),
                })?;
            st.active.remove(&self.leg_id);
        }
        if let Some(sink) = &self.ledger.sink {
            sink.release(&self.leg_id, now_ns)
                .map_err(|detail| LlmError::SpendLeaseStoreFailed { detail })?;
        }
        Ok(())
    }
}

impl Drop for SpendReservationGuard {
    fn drop(&mut self) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        {
            let mut st = self.ledger.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active.remove(&self.leg_id);
        }
        if let Some(sink) = &self.ledger.sink {
            let _ = sink.release(&self.leg_id, system_now_ns());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QuotaTracker;
    use crate::router::{FallbackLadder, LlmRouter, RouteCandidate};
    use crate::types::{
        AccountHandle, AccountLeaseGuard, BillingClass, BlobDigest, CacheRetention, CancelToken,
        CredentialPool, GrammarConstraint, LlmRequest, LlmTransport, LlmUsage, ModelIntent,
        QuarantineState, RotationStrategy, StreamChunk,
    };
    use async_trait::async_trait;
    use srx_proto::{EgressTier, IdempotencyKey, OrgKeySig, SessionId};
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    fn sample_lease(
        budget_micro_usd: u64,
        max_request_micro_usd: Option<u64>,
        allow_local_fallback: bool,
    ) -> SpendLeaseV1 {
        SpendLeaseV1 {
            schema_ver: SPEND_LEASE_V1_SCHEMA_VER,
            lease_id: "01950000-0000-7000-8000-000000000001".to_owned(),
            org_scope: "acme".to_owned(),
            signer_set_epoch: 1,
            cost_center: Some("eng-101".to_owned()),
            principal_scope: "agent:test".to_owned(),
            budget_micro_usd,
            max_request_micro_usd,
            issued_ns: 1_000_000_000_000,
            expires_ns: 2_000_000_000_000,
            allow_local_fallback,
            signature: OrgKeySig {
                key_id: "k1".to_owned(),
                signature_hex: "00".repeat(64),
            },
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        events: Mutex<Vec<String>>,
    }

    impl SpendReservationSink for RecordingSink {
        fn reserve(
            &self,
            leg_id: &str,
            _lease_id: &str,
            _request_id: &str,
            _target_id: &str,
            reserved_micro_usd: u64,
            _expires_ns: i64,
            _now_ns: i64,
        ) -> Result<(), String> {
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("reserve:{leg_id}:{reserved_micro_usd}"));
            Ok(())
        }

        fn settle(
            &self,
            leg_id: &str,
            settled_micro_usd: u64,
            _settled_estimated: bool,
            _now_ns: i64,
        ) -> Result<(), String> {
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("settle:{leg_id}:{settled_micro_usd}"));
            Ok(())
        }

        fn release(&self, leg_id: &str, _now_ns: i64) -> Result<(), String> {
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("release:{leg_id}"));
            Ok(())
        }
    }

    struct FixedCatalog {
        price: Option<(u64, u64)>,
    }

    impl ModelCatalog for FixedCatalog {
        fn context_window(&self, _model_id: &str) -> Option<u32> {
            Some(128_000)
        }
        fn price_micros_per_mtok(&self, model_id: &str) -> Option<(u64, u64)> {
            if model_id == "unknown-price" {
                None
            } else {
                self.price
            }
        }
        fn provider_count(&self) -> usize {
            1
        }
        fn catalog_digest(&self) -> BlobDigest {
            BlobDigest(srx_proto::ContentDigest([0u8; 32]))
        }
    }

    struct OneAcctPool {
        active: Arc<AtomicU32>,
    }

    #[async_trait]
    impl CredentialPool for OneAcctPool {
        async fn select(
            &self,
            provider: &str,
            _strategy: RotationStrategy,
            _prefix_hash: BlobDigest,
        ) -> Result<AccountLeaseGuard, LlmError> {
            self.active.fetch_add(1, Ordering::SeqCst);
            Ok(AccountLeaseGuard::new(
                AccountHandle(format!("{provider}-acct")),
                Arc::clone(&self.active),
            ))
        }
        async fn report_status(
            &self,
            _account: &AccountHandle,
            _http_status: u16,
            _retry_after_ms: Option<u64>,
        ) -> QuarantineState {
            QuarantineState::Active
        }
        async fn refresh_once(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            Ok(())
        }
    }

    struct StubTransport {
        reply: String,
        fail_with: Option<u16>,
        calls: Arc<AtomicUsize>,
        usage_micros: u64,
    }

    #[async_trait]
    impl LlmTransport for StubTransport {
        async fn complete(
            &self,
            _account: &AccountHandle,
            _req: LlmRequest,
        ) -> Result<(String, LlmUsage), LlmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(status) = self.fail_with {
                return Err(LlmError::PermissionDenied { status });
            }
            Ok((
                self.reply.clone(),
                LlmUsage {
                    input_tokens: 100,
                    cached_input_tokens: 0,
                    cache_creation_input_tokens: 0,
                    output_tokens: 50,
                    cache_miss_reason: None,
                    estimated_usd_micros: self.usage_micros,
                },
            ))
        }

        async fn stream(
            &self,
            _account: &AccountHandle,
            _req: LlmRequest,
            _cancel: CancelToken,
        ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
            Err(LlmError::TransportFailed {
                detail: "unused".to_owned(),
            })
        }

        async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
            Ok(())
        }
    }

    fn test_req(intent: ModelIntent, model_id: &str, max_output_tokens: u32) -> LlmRequest {
        LlmRequest {
            session: SessionId([1u8; 16]),
            idempotency_key: IdempotencyKey([3u8; 16]),
            prefix_hash: BlobDigest(srx_proto::ContentDigest([2u8; 32])),
            model_id: model_id.to_owned(),
            intent,
            cache_retention: CacheRetention::Default,
            grammar: GrammarConstraint::None,
            max_output_tokens,
            messages_json: r#"[{"role":"user","content":"hello world"}]"#.to_owned(),
            declassification_receipt_b64: None,
            upstream_host: None,
            upstream_scheme: None,
            upstream_path: None,
            wire_protocol: None,
            trace_ctx: None,
        }
    }

    #[test]
    fn concurrent_reservations_prevent_oversubscription_and_drop_releases() -> Result<(), LlmError>
    {
        let sink = Arc::new(RecordingSink::default());
        let ledger = Arc::new(
            SpendLeaseLedger::new(sample_lease(300, None, false), 0)?
                .with_sink(Arc::clone(&sink) as Arc<dyn SpendReservationSink>),
        );
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::new();
        for idx in 0..16usize {
            let l = Arc::clone(&ledger);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                l.reserve(
                    &format!("leg-{idx}"),
                    "req",
                    "spend-lease:test",
                    100,
                    1_500_000_000_000,
                )
            }));
        }
        let mut guards = Vec::new();
        let mut exceeded = 0usize;
        for h in handles {
            let res = h.join().map_err(|_| LlmError::SpendLeaseStoreFailed {
                detail: "thread panicked".to_owned(),
            })?;
            match res {
                Ok(g) => guards.push(g),
                Err(LlmError::SpendLeaseExceeded { .. }) => exceeded += 1,
                Err(other) => return Err(other),
            }
        }
        assert_eq!(guards.len(), 3);
        assert_eq!(exceeded, 13);
        assert_eq!(ledger.snapshot().reserved_micro_usd, 300);
        assert_eq!(ledger.snapshot().remaining_micro_usd, 0);

        // Drop all 3 guards without settling -> auto-release restores full balance.
        drop(guards);
        assert_eq!(ledger.snapshot().reserved_micro_usd, 0);
        assert_eq!(ledger.snapshot().remaining_micro_usd, 300);
        let evs = sink.events.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(evs.iter().filter(|e| e.starts_with("reserve:")).count(), 3);
        assert_eq!(evs.iter().filter(|e| e.starts_with("release:")).count(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn router_enforces_cap_fallback_verify_no_downgrade_expiry_pricing_and_sink()
    -> Result<(), LlmError> {
        let remote_calls = Arc::new(AtomicUsize::new(0));
        let local_calls = Arc::new(AtomicUsize::new(0));
        let pool = Arc::new(OneAcctPool {
            active: Arc::new(AtomicU32::new(0)),
        });
        let catalog = Arc::new(FixedCatalog {
            price: Some((10_000_000, 10_000_000)),
        });
        let remote = Arc::new(StubTransport {
            reply: "remote-ok".to_owned(),
            fail_with: None,
            calls: Arc::clone(&remote_calls),
            usage_micros: 1_500,
        });
        let local = Arc::new(StubTransport {
            reply: "local-ok".to_owned(),
            fail_with: None,
            calls: Arc::clone(&local_calls),
            usage_micros: 0,
        });

        let ladder = FallbackLadder::default_ladder()
            .with_candidates(
                ModelIntent::Standard,
                vec![
                    RouteCandidate::new("openai", "gpt-5", "openai", false)
                        .with_billing_class(BillingClass::ByokDirect),
                    RouteCandidate::new("local", "qwen-local", "qwen", true)
                        .with_billing_class(BillingClass::LocalFree),
                ],
            )
            .with_candidates(
                ModelIntent::Verify,
                vec![
                    RouteCandidate::new("openai", "gpt-5", "openai", false)
                        .with_billing_class(BillingClass::ByokDirect),
                    RouteCandidate::new("local", "qwen-local", "qwen", true)
                        .with_billing_class(BillingClass::LocalFree),
                ],
            );

        // 1. Cap trip with allow_local_fallback = false fails closed with SpendLeaseExceeded.
        let strict_ledger = Arc::new(SpendLeaseLedger::new(sample_lease(100, None, false), 0)?);
        let strict_router = LlmRouter::new(
            Arc::clone(&catalog) as Arc<dyn ModelCatalog>,
            Arc::clone(&pool) as Arc<dyn CredentialPool>,
            Arc::clone(&remote) as Arc<dyn LlmTransport>,
            Arc::new(QuotaTracker::default()),
            ladder.clone(),
            EgressTier::InternetRelay,
        )
        .with_local_transport(Arc::clone(&local) as Arc<dyn LlmTransport>)
        .with_clock(Arc::new(|| 1_500_000_000_000))
        .with_spend_lease(strict_ledger);
        let err = strict_router
            .route_complete(test_req(ModelIntent::Standard, "gpt-5", 100), None)
            .await;
        assert!(matches!(err, Err(LlmError::SpendLeaseExceeded { .. })));
        assert_eq!(remote_calls.load(Ordering::SeqCst), 0);
        assert_eq!(local_calls.load(Ordering::SeqCst), 0);

        // 2. Cap trip with allow_local_fallback = true + Standard falls back to free local slot.
        let fb_ledger = Arc::new(SpendLeaseLedger::new(sample_lease(100, None, true), 0)?);
        let fb_router = LlmRouter::new(
            Arc::clone(&catalog) as Arc<dyn ModelCatalog>,
            Arc::clone(&pool) as Arc<dyn CredentialPool>,
            Arc::clone(&remote) as Arc<dyn LlmTransport>,
            Arc::new(QuotaTracker::default()),
            ladder.clone(),
            EgressTier::InternetRelay,
        )
        .with_local_transport(Arc::clone(&local) as Arc<dyn LlmTransport>)
        .with_clock(Arc::new(|| 1_500_000_000_000))
        .with_spend_lease(Arc::clone(&fb_ledger));
        let ok = fb_router
            .route_complete(test_req(ModelIntent::Standard, "gpt-5", 100), None)
            .await?;
        assert_eq!(ok.value, "local-ok");
        assert_eq!(local_calls.load(Ordering::SeqCst), 1);

        // 3. Cap trip with allow_local_fallback = true + Verify NEVER silently downgrades.
        let verify_err = fb_router
            .route_complete(
                test_req(ModelIntent::Verify, "gpt-5", 100),
                Some("anthropic"),
            )
            .await;
        assert!(matches!(
            verify_err,
            Err(LlmError::SpendLeaseExceeded { .. })
        ));
        assert_eq!(local_calls.load(Ordering::SeqCst), 1);

        // 4. Expired lease fails closed.
        let exp_router = LlmRouter::new(
            Arc::clone(&catalog) as Arc<dyn ModelCatalog>,
            Arc::clone(&pool) as Arc<dyn CredentialPool>,
            Arc::clone(&remote) as Arc<dyn LlmTransport>,
            Arc::new(QuotaTracker::default()),
            ladder.clone(),
            EgressTier::InternetRelay,
        )
        .with_clock(Arc::new(|| 2_500_000_000_000))
        .with_spend_lease(Arc::new(SpendLeaseLedger::new(
            sample_lease(1_000_000, None, false),
            0,
        )?));
        assert!(matches!(
            exp_router
                .route_complete(test_req(ModelIntent::Standard, "gpt-5", 100), None)
                .await,
            Err(LlmError::SpendLeaseExpired { .. })
        ));

        // 5. Unknown-price remote model fails closed with SpendLeasePricingUnknown.
        let unknown_ladder = FallbackLadder::default_ladder().with_candidates(
            ModelIntent::Standard,
            vec![
                RouteCandidate::new("openai", "unknown-price", "openai", false)
                    .with_billing_class(BillingClass::ByokDirect),
            ],
        );
        let unknown_router = LlmRouter::new(
            Arc::clone(&catalog) as Arc<dyn ModelCatalog>,
            Arc::clone(&pool) as Arc<dyn CredentialPool>,
            Arc::clone(&remote) as Arc<dyn LlmTransport>,
            Arc::new(QuotaTracker::default()),
            unknown_ladder,
            EgressTier::InternetRelay,
        )
        .with_clock(Arc::new(|| 1_500_000_000_000))
        .with_spend_lease(Arc::new(SpendLeaseLedger::new(
            sample_lease(1_000_000, None, false),
            0,
        )?));
        assert!(matches!(
            unknown_router
                .route_complete(test_req(ModelIntent::Standard, "unknown-price", 100), None)
                .await,
            Err(LlmError::SpendLeasePricingUnknown { .. })
        ));

        // 6. Sink records reserve -> settle on success and reserve -> release on failure.
        let sink = Arc::new(RecordingSink::default());
        let settle_ledger = Arc::new(
            SpendLeaseLedger::new(sample_lease(1_000_000, None, false), 0)?
                .with_sink(Arc::clone(&sink) as Arc<dyn SpendReservationSink>),
        );
        let ok_router = LlmRouter::new(
            Arc::clone(&catalog) as Arc<dyn ModelCatalog>,
            Arc::clone(&pool) as Arc<dyn CredentialPool>,
            Arc::clone(&remote) as Arc<dyn LlmTransport>,
            Arc::new(QuotaTracker::default()),
            ladder.clone(),
            EgressTier::InternetRelay,
        )
        .with_clock(Arc::new(|| 1_500_000_000_000))
        .with_spend_lease(Arc::clone(&settle_ledger));
        let settled_out = ok_router
            .route_complete(test_req(ModelIntent::Standard, "gpt-5", 100), None)
            .await?;
        assert_eq!(settled_out.value, "remote-ok");
        assert_eq!(settle_ledger.snapshot().settled_micro_usd, 1_500);

        let fail_transport = Arc::new(StubTransport {
            reply: String::new(),
            fail_with: Some(403),
            calls: Arc::new(AtomicUsize::new(0)),
            usage_micros: 0,
        });
        let fail_ladder = FallbackLadder::default_ladder().with_candidates(
            ModelIntent::Standard,
            vec![
                RouteCandidate::new("openai", "gpt-5", "openai", false)
                    .with_billing_class(BillingClass::ByokDirect),
            ],
        );
        let fail_router = LlmRouter::new(
            catalog as Arc<dyn ModelCatalog>,
            pool as Arc<dyn CredentialPool>,
            fail_transport as Arc<dyn LlmTransport>,
            Arc::new(QuotaTracker::default()),
            fail_ladder,
            EgressTier::InternetRelay,
        )
        .with_clock(Arc::new(|| 1_500_000_000_000))
        .with_spend_lease(settle_ledger);
        assert!(
            fail_router
                .route_complete(test_req(ModelIntent::Standard, "gpt-5", 100), None)
                .await
                .is_err()
        );
        let evs = sink.events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            evs.iter()
                .any(|e| e.starts_with("reserve:") && e.ends_with(":1110"))
        );
        assert!(
            evs.iter()
                .any(|e| e.starts_with("settle:") && e.ends_with(":1500"))
        );
        assert!(evs.iter().any(|e| e.starts_with("release:")));
        Ok(())
    }

    #[test]
    fn estimate_floors_to_one_for_paid_models_and_rejects_exhausted_or_oversized_ttl()
    -> Result<(), LlmError> {
        let cheap_paid = FixedCatalog {
            price: Some((100_000, 100_000)),
        };
        let est = estimate_max_request_cost_micros(&cheap_paid, "openai", "gpt-5-mini", 4, 1)?;
        assert!(est >= 1, "paid model upper-bound estimate must not be zero");

        let free_local = FixedCatalog {
            price: Some((0, 0)),
        };
        assert_eq!(
            estimate_max_request_cost_micros(&free_local, "local", "qwen-local", 4, 1)?,
            0
        );

        let exhausted = Arc::new(SpendLeaseLedger::new(sample_lease(100, None, false), 100)?);
        assert!(matches!(
            exhausted.reserve("leg-zero", "req-1", "spend:test", 0, 1_500_000_000_000),
            Err(LlmError::SpendLeaseExceeded {
                remaining_micro_usd: 0,
                ..
            })
        ));

        let active = Arc::new(SpendLeaseLedger::new(sample_lease(100, None, false), 0)?);
        assert!(matches!(
            active.reserve("leg-1", "", "spend:test", 10, 1_500_000_000_000),
            Err(LlmError::SpendLeaseStoreFailed { .. })
        ));
        assert!(matches!(
            active.reserve("leg-1", "req-1", "bad\nid", 10, 1_500_000_000_000),
            Err(LlmError::SpendLeaseStoreFailed { .. })
        ));

        let mut bad_ttl = sample_lease(100, None, false);
        bad_ttl.expires_ns = bad_ttl.issued_ns + MAX_SPEND_LEASE_TTL_NS + 1;
        assert!(matches!(
            SpendLeaseLedger::new(bad_ttl, 0),
            Err(LlmError::SpendLeaseStoreFailed { .. })
        ));

        let mut bad_id = sample_lease(100, None, false);
        bad_id.lease_id = "bad id\u{202E}".to_owned();
        assert!(matches!(
            SpendLeaseLedger::new(bad_id, 0),
            Err(LlmError::SpendLeaseStoreFailed { .. })
        ));
        Ok(())
    }
}
