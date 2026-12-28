//! Fallback ladder router, quota-aware failover, cost math, and cache-miss attribution (`FF-038`, `V-AGT-25`).

use crate::lease::hex_lower_bytes;
use crate::quota::system_now_ns;
use crate::{
    AccountHandle, AirgapLlmGate, BillingClass, BlobDigest, CacheMissReason, CacheRetention,
    CancelToken, CredentialPool, EngineKind, GrammarValidator, LlmError, LlmRequest, LlmTransport,
    LlmUsage, MAX_RETRY_WALL_MS, ModelCatalog, ModelIntent, QuotaDecision, QuotaTracker,
    RotationStrategy, RuntimeClass, SpendLeaseLedger, StreamChunk,
    estimate_max_request_cost_micros, has_dynamic_aggregator_suffix, quota_key,
};
use serde::{Deserialize, Serialize};
use srx_proto::{EgressTier, HoldReason, MeshPrivateScope, StandardProfile};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Price multiplier in basis points for cached input tokens (`1_000` = `10%`).
pub const DEFAULT_CACHED_INPUT_DISCOUNT_BPS: u16 = 1_000;
/// Price multiplier in basis points for cache-write input tokens (`12_500` = `1.25x`).
pub const DEFAULT_CACHE_WRITE_SURCHARGE_BPS: u16 = 12_500;
/// Default TTL in nanoseconds for prompt caches (`5 min`).
pub const DEFAULT_TTL_EXPIRY_NS: i64 = 300_000_000_000;
/// Maximum account rotations attempted per candidate model.
pub const MAX_POOL_ROTATIONS_PER_CANDIDATE: usize = 8;
/// Maximum transport attempts across the fallback ladder.
pub const MAX_ROUTE_ATTEMPTS: usize = 12;
/// Maximum number of session cache-affinity entries retained in memory.
pub const MAX_TRACKED_SESSIONS: usize = 1_024;
/// Maximum number of stream chunks buffered by [`LlmRouter::route_stream`].
pub const MAX_STREAM_CHUNKS: usize = 65_536;
/// Maximum cumulative stream text bytes buffered by [`LlmRouter::route_stream`] (`16 MiB`).
pub const MAX_STREAM_TEXT_BYTES: usize = 16 * 1024 * 1024;

fn is_invalid_routing_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn has_invalid_routing_chars(s: &str) -> bool {
    s.chars().any(is_invalid_routing_char)
}

fn valid_lan_endpoint(lan_endpoint: Option<&str>) -> Option<&str> {
    let ep = lan_endpoint?.trim();
    if ep.is_empty() || has_invalid_routing_chars(ep) || ep.chars().any(char::is_whitespace) {
        return None;
    }
    Some(ep)
}

const SCALE_PER_MTOK_BPS: u128 = 10_000_000_000;

const fn default_billing_class() -> BillingClass {
    BillingClass::MeteredPayg
}

/// One model candidate inside a [`FallbackLadder`] tier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCandidate {
    pub provider: String,
    pub model_id: String,
    pub family: String,
    pub is_local: bool,
    pub strategy: RotationStrategy,
    #[serde(default = "default_billing_class")]
    pub billing_class: BillingClass,
    #[serde(default)]
    pub allow_dynamic_routing: bool,
}

impl RouteCandidate {
    /// Creates a candidate that defaults to [`RotationStrategy::StickyCache`].
    pub fn new(
        provider: impl Into<String>,
        model_id: impl Into<String>,
        family: impl Into<String>,
        is_local: bool,
    ) -> Self {
        Self {
            provider: provider.into(),
            model_id: model_id.into(),
            family: family.into(),
            is_local,
            strategy: RotationStrategy::StickyCache,
            billing_class: if is_local {
                BillingClass::LocalFree
            } else {
                BillingClass::MeteredPayg
            },
            allow_dynamic_routing: false,
        }
    }

    /// Overrides the account-pool [`RotationStrategy`] for this candidate.
    pub fn with_strategy(mut self, strategy: RotationStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Overrides the [`BillingClass`] assigned to this candidate (`ADR-0014`).
    pub fn with_billing_class(mut self, billing_class: BillingClass) -> Self {
        self.billing_class = billing_class;
        self
    }

    /// Explicitly permits dynamic aggregator suffixes (`:fastest`, `:cheapest`, `:auto`).
    pub fn with_allow_dynamic_routing(mut self, allow: bool) -> Self {
        self.allow_dynamic_routing = allow;
        self
    }
}

/// Explicit local-first routing outcome for `select_route`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteDecision {
    Local(RuntimeClass, EngineKind),
    LanVpn(String),
    CloudProxy,
    AvailabilityHold { reason: HoldReason },
    Hold(String),
    Deny(String),
}

/// Mutable router state tracking the active foreground cancellation token.
#[derive(Clone, Debug, Default)]
pub struct RouterState {
    pub active_fg_cancel: Option<CancelToken>,
}

impl RouterState {
    /// Cancels and clears the active foreground turn (used on `EditPredict`).
    pub fn cancel_foreground(&mut self) -> bool {
        if let Some(tok) = self.active_fg_cancel.take() {
            tok.cancel();
            true
        } else {
            false
        }
    }
}

/// Emits a typed [`RouteDecision::AvailabilityHold`] for donor preemption with zero silent downgrade.
pub fn donor_preemption_hold(local_model: &str) -> (RouteDecision, String) {
    let clean_model: String = local_model
        .chars()
        .filter(|c| !is_invalid_routing_char(*c))
        .collect();
    let label = clean_model.trim();
    (
        RouteDecision::AvailabilityHold {
            reason: HoldReason::DonorPreempted,
        },
        format!("[Retry on mesh] [Run on local {label}] [Cancel]"),
    )
}

/// Pure local-first route selector enforcing `RuntimeClass`, `EgressTier`, `StandardProfile`,
/// and opt-in [`MeshPrivateScope`].
pub fn select_route(
    intent: ModelIntent,
    tier: EgressTier,
    available_local: Option<(RuntimeClass, EngineKind)>,
    has_distinct_local: bool,
    lan_endpoint: Option<&str>,
    profile: StandardProfile,
    scope: MeshPrivateScope,
) -> RouteDecision {
    let eligible_local = available_local.filter(|(class, _)| {
        !(*class == RuntimeClass::DiscoveredBestEffort
            && (intent == ModelIntent::LocalPrivate || tier == EgressTier::AirgapLocal))
    });

    if intent == ModelIntent::LocalPrivate {
        if tier == EgressTier::AirgapLocal {
            return match eligible_local {
                Some((RuntimeClass::SupervisedAirgap, kind)) => {
                    RouteDecision::Local(RuntimeClass::SupervisedAirgap, kind)
                }
                _ => RouteDecision::Hold("no supervised airgap engine available".to_owned()),
            };
        }
        return match eligible_local {
            Some((RuntimeClass::SupervisedAirgap, kind)) => {
                RouteDecision::Local(RuntimeClass::SupervisedAirgap, kind)
            }
            Some((RuntimeClass::PersonalMeshSupervised, kind))
                if scope == MeshPrivateScope::PersonalFleet =>
            {
                RouteDecision::Local(RuntimeClass::PersonalMeshSupervised, kind)
            }
            _ if scope == MeshPrivateScope::PersonalFleet => match valid_lan_endpoint(lan_endpoint)
            {
                Some(ep) => RouteDecision::LanVpn(ep.to_owned()),
                None => RouteDecision::Hold(
                    "LocalPrivate requires supervised local or PersonalFleet mesh peer".to_owned(),
                ),
            },
            _ => RouteDecision::Hold(
                "LocalPrivate requires local-only supervised engine or opt-in personal-fleet scope"
                    .to_owned(),
            ),
        };
    }

    if intent == ModelIntent::Verify {
        if let Some((class, kind)) = eligible_local
            && has_distinct_local
        {
            return RouteDecision::Local(class, kind);
        }
        return match tier {
            EgressTier::AirgapLocal => {
                RouteDecision::Hold("distinct verifier required under AirgapLocal".to_owned())
            }
            EgressTier::LanVpnMesh => match valid_lan_endpoint(lan_endpoint) {
                Some(ep) => RouteDecision::LanVpn(ep.to_owned()),
                None => {
                    RouteDecision::Hold("distinct verifier required under LanVpnMesh".to_owned())
                }
            },
            EgressTier::InternetRelay => RouteDecision::CloudProxy,
        };
    }

    match tier {
        EgressTier::AirgapLocal => match eligible_local {
            Some((class, kind)) => RouteDecision::Local(class, kind),
            None => RouteDecision::Hold("no supervised airgap engine available".to_owned()),
        },
        EgressTier::LanVpnMesh => match eligible_local {
            Some((class, kind)) => RouteDecision::Local(class, kind),
            None => match valid_lan_endpoint(lan_endpoint) {
                Some(ep) => RouteDecision::LanVpn(ep.to_owned()),
                None => RouteDecision::Deny("public cloud blocked under LanVpnMesh".to_owned()),
            },
        },
        EgressTier::InternetRelay => match intent {
            ModelIntent::Quick | ModelIntent::EditPredict => match eligible_local {
                Some((class, kind)) => RouteDecision::Local(class, kind),
                None => RouteDecision::CloudProxy,
            },
            ModelIntent::Standard => match profile {
                StandardProfile::LocalOnly => match eligible_local {
                    Some((class, kind)) => RouteDecision::Local(class, kind),
                    None => RouteDecision::Hold(
                        "local_only profile requires an eligible local engine".to_owned(),
                    ),
                },
                StandardProfile::Hybrid => match eligible_local {
                    Some((class, kind)) => RouteDecision::Local(class, kind),
                    None => RouteDecision::CloudProxy,
                },
            },
            ModelIntent::Deep => RouteDecision::CloudProxy,
            ModelIntent::Verify | ModelIntent::LocalPrivate => RouteDecision::CloudProxy,
        },
    }
}

/// Ordered candidate lists indexed by [`ModelIntent`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackLadder {
    quick: Vec<RouteCandidate>,
    standard: Vec<RouteCandidate>,
    deep: Vec<RouteCandidate>,
    verify: Vec<RouteCandidate>,
    local_private: Vec<RouteCandidate>,
}

impl Default for FallbackLadder {
    fn default() -> Self {
        Self::default_ladder()
    }
}

impl FallbackLadder {
    /// Builds the default fallback ladder from bundled offline models.
    pub fn default_ladder() -> Self {
        Self {
            quick: vec![
                RouteCandidate::new("mistral", "devstral-small", "mistral", false),
                RouteCandidate::new("deepseek", "deepseek-r1", "deepseek", false),
                RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true),
            ],
            standard: vec![
                RouteCandidate::new("anthropic", "claude-sonnet-4", "claude", false),
                RouteCandidate::new("openai", "gpt-5", "gpt", false),
                RouteCandidate::new("google", "gemini-2.5-pro", "gemini", false),
            ],
            deep: vec![
                RouteCandidate::new("anthropic", "claude-opus-4", "claude", false),
                RouteCandidate::new("openai", "gpt-5", "gpt", false),
                RouteCandidate::new("google", "gemini-2.5-pro", "gemini", false),
            ],
            verify: vec![
                RouteCandidate::new("openai", "gpt-5", "gpt", false),
                RouteCandidate::new("anthropic", "claude-sonnet-4", "claude", false),
                RouteCandidate::new("google", "gemini-2.5-pro", "gemini", false),
                RouteCandidate::new("deepseek", "deepseek-r1", "deepseek", false),
            ],
            local_private: vec![
                RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true),
                RouteCandidate::new("llama-cpp", "local-gguf", "llama", true),
                RouteCandidate::new("mlx-lm", "local-mlx", "mlx", true),
            ],
        }
    }

    /// Returns the configured candidate slice for `intent`.
    pub fn candidates_for(&self, intent: ModelIntent) -> &[RouteCandidate] {
        match intent {
            ModelIntent::Quick => &self.quick,
            ModelIntent::Standard => &self.standard,
            ModelIntent::Deep => &self.deep,
            ModelIntent::Verify => &self.verify,
            ModelIntent::LocalPrivate => &self.local_private,
            ModelIntent::EditPredict => &self.quick,
        }
    }

    /// Returns a mutable candidate vector for `intent`.
    pub fn candidates_for_mut(&mut self, intent: ModelIntent) -> &mut Vec<RouteCandidate> {
        match intent {
            ModelIntent::Quick => &mut self.quick,
            ModelIntent::Standard => &mut self.standard,
            ModelIntent::Deep => &mut self.deep,
            ModelIntent::Verify => &mut self.verify,
            ModelIntent::LocalPrivate => &mut self.local_private,
            ModelIntent::EditPredict => &mut self.quick,
        }
    }

    /// Replaces the candidate list for `intent`.
    pub fn with_candidates(mut self, intent: ModelIntent, candidates: Vec<RouteCandidate>) -> Self {
        *self.candidates_for_mut(intent) = candidates;
        self
    }

    /// Resolves eligible candidates and enforces airgap limits and distinct-family `Verify`.
    pub fn resolve(
        &self,
        intent: ModelIntent,
        egress_tier: EgressTier,
        author_family: Option<&str>,
    ) -> Result<Vec<RouteCandidate>, LlmError> {
        let gate = AirgapLlmGate::new(egress_tier);
        let effective_intent = gate.route_intent(intent);
        let mut candidates = self.candidates_for(effective_intent).to_vec();

        if egress_tier == EgressTier::AirgapLocal || effective_intent == ModelIntent::LocalPrivate {
            candidates.retain(|c| c.is_local);
            if candidates.is_empty() {
                return Err(LlmError::AirgapBlocked);
            }
        }

        if intent == ModelIntent::Verify {
            let Some(af) = author_family
                .map(str::trim)
                .filter(|s| !s.is_empty() && !has_invalid_routing_chars(s))
            else {
                return Err(LlmError::NoEligibleCandidate { intent });
            };
            candidates.retain(|c| {
                let fam = c.family.trim();
                !fam.is_empty() && !has_invalid_routing_chars(fam) && !fam.eq_ignore_ascii_case(af)
            });
            if candidates.is_empty() {
                return Err(LlmError::NoEligibleCandidate { intent });
            }
        }

        if candidates.is_empty() {
            return Err(LlmError::NoEligibleCandidate {
                intent: effective_intent,
            });
        }
        Ok(candidates)
    }
}

/// Integer break-even estimate to switch a warm prompt cache (`V-AGT-25`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSwitchEstimate {
    pub current_model: String,
    pub target_model: String,
    pub stay_cost_micros: u128,
    pub switch_cost_micros: u128,
    pub is_worth_switching: bool,
    pub break_even_turns: Option<u64>,
}

/// Routed completion or stream output with attribution metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteOutcome<T> {
    pub value: T,
    pub usage: LlmUsage,
    pub provider: String,
    pub model_id: String,
    pub account: AccountHandle,
    pub attempts: u8,
}

#[derive(Clone)]
struct SessionAffinity {
    prefix_hash: BlobDigest,
    provider: String,
    account: AccountHandle,
    last_used_ns: i64,
}

enum RouteResult {
    Complete(String, LlmUsage),
    Stream(Vec<StreamChunk>, LlmUsage),
}

/// Airgap-safe, quota-aware router that combines catalog, pool, and transports (`FF-038`).
pub struct LlmRouter {
    catalog: Arc<dyn ModelCatalog>,
    pool: Arc<dyn CredentialPool>,
    transport: Arc<dyn LlmTransport>,
    local_transport: Option<Arc<dyn LlmTransport>>,
    quota: Arc<QuotaTracker>,
    backpressure: Arc<crate::AmberBackpressureController>,
    ladder: FallbackLadder,
    egress_tier: EgressTier,
    allow_paid_spillover: bool,
    spend_lease: Option<Arc<SpendLeaseLedger>>,
    cache_ttl_ns: i64,
    now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    affinity: Mutex<BTreeMap<[u8; 16], SessionAffinity>>,
}

impl fmt::Debug for LlmRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sessions = self
            .affinity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        f.debug_struct("LlmRouter")
            .field("egress_tier", &self.egress_tier)
            .field("cache_ttl_ns", &self.cache_ttl_ns)
            .field("has_local_transport", &self.local_transport.is_some())
            .field("tracked_sessions", &sessions)
            .finish()
    }
}

impl LlmRouter {
    /// Creates a new router bound to `egress_tier` and the given runtime dependencies.
    pub fn new(
        catalog: Arc<dyn ModelCatalog>,
        pool: Arc<dyn CredentialPool>,
        transport: Arc<dyn LlmTransport>,
        quota: Arc<QuotaTracker>,
        ladder: FallbackLadder,
        egress_tier: EgressTier,
    ) -> Self {
        Self {
            catalog,
            pool,
            transport,
            local_transport: None,
            quota,
            backpressure: Arc::new(crate::AmberBackpressureController::new()),
            ladder,
            egress_tier,
            allow_paid_spillover: false,
            spend_lease: None,
            cache_ttl_ns: DEFAULT_TTL_EXPIRY_NS,
            now_ns_fn: Arc::new(system_now_ns),
            affinity: Mutex::new(BTreeMap::new()),
        }
    }

    /// Injects a deterministic clock for TTL expiry and affinity tests.
    pub fn with_clock(mut self, now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.now_ns_fn = now_ns_fn;
        self
    }

    /// Sets the TTL expiry threshold in milliseconds for prompt caches.
    pub fn with_cache_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.cache_ttl_ns = i64::try_from(ttl_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        self
    }

    /// Attaches a dedicated transport for `is_local` candidates.
    pub fn with_local_transport(mut self, local_transport: Arc<dyn LlmTransport>) -> Self {
        self.local_transport = Some(local_transport);
        self
    }

    /// Controls whether an exhausted [`BillingClass::QuotaPack`] may spill to paid candidates.
    pub fn with_allow_paid_spillover(mut self, allow: bool) -> Self {
        self.allow_paid_spillover = allow;
        self
    }

    /// Attaches a local anti-burst [`SpendLeaseLedger`] enforcing hard per-agent budgets.
    pub fn with_spend_lease(mut self, ledger: Arc<SpendLeaseLedger>) -> Self {
        self.spend_lease = Some(ledger);
        self
    }

    /// Returns the attached [`SpendLeaseLedger`], if any.
    pub fn spend_lease(&self) -> Option<&Arc<SpendLeaseLedger>> {
        self.spend_lease.as_ref()
    }

    /// Returns the active [`EgressTier`].
    pub fn egress_tier(&self) -> EgressTier {
        self.egress_tier
    }

    /// Returns a reference to the active [`FallbackLadder`].
    pub fn ladder(&self) -> &FallbackLadder {
        &self.ladder
    }

    /// Returns a shared handle to the underlying [`QuotaTracker`].
    pub fn quota(&self) -> Arc<QuotaTracker> {
        Arc::clone(&self.quota)
    }

    /// Attaches a shared [`AmberBackpressureController`](crate::AmberBackpressureController).
    pub fn with_backpressure(
        mut self,
        controller: Arc<crate::AmberBackpressureController>,
    ) -> Self {
        self.backpressure = controller;
        self
    }

    /// Returns a shared handle to the active [`AmberBackpressureController`](crate::AmberBackpressureController).
    pub fn backpressure(&self) -> Arc<crate::AmberBackpressureController> {
        Arc::clone(&self.backpressure)
    }

    /// Caps concurrent fan-out slots for `provider` under `amber` (`<= 2`) or `red` (`0`).
    pub fn effective_fanout_slots(&self, provider: &str, requested_slots: u32) -> u32 {
        self.backpressure
            .effective_fanout_slots(provider, requested_slots)
    }

    /// Estimates break-even turns to switch from a warm cached model (`V-AGT-25`).
    /// Returns `None` when either model is absent from the catalog.
    pub fn estimate_cache_switch(
        &self,
        current_model: &str,
        target_model: &str,
        prefix_tokens: u32,
        avg_new_input_tokens: u32,
        avg_output_tokens: u32,
        remaining_turns: u64,
    ) -> Option<CacheSwitchEstimate> {
        let (cur_in, cur_out) = self.catalog.price_micros_per_mtok(current_model)?;
        let (tgt_in, tgt_out) = self.catalog.price_micros_per_mtok(target_model)?;

        let discount = u128::from(DEFAULT_CACHED_INPUT_DISCOUNT_BPS);
        let bps: u128 = 10_000;
        let prefix = u128::from(prefix_tokens);
        let new_in = u128::from(avg_new_input_tokens);
        let new_out = u128::from(avg_output_tokens);

        let cur_cached_prefix_scaled = prefix
            .saturating_mul(u128::from(cur_in))
            .saturating_mul(discount);
        let cur_new_scaled = new_in
            .saturating_mul(u128::from(cur_in))
            .saturating_add(new_out.saturating_mul(u128::from(cur_out)))
            .saturating_mul(bps);
        let stay_per_turn_scaled = cur_cached_prefix_scaled.saturating_add(cur_new_scaled);

        let tgt_cold_prefix_scaled = prefix
            .saturating_mul(u128::from(tgt_in))
            .saturating_mul(bps);
        let tgt_warm_prefix_scaled = prefix
            .saturating_mul(u128::from(tgt_in))
            .saturating_mul(discount);
        let tgt_new_scaled = new_in
            .saturating_mul(u128::from(tgt_in))
            .saturating_add(new_out.saturating_mul(u128::from(tgt_out)))
            .saturating_mul(bps);
        let tgt_turn1_scaled = tgt_cold_prefix_scaled.saturating_add(tgt_new_scaled);
        let tgt_later_scaled = tgt_warm_prefix_scaled.saturating_add(tgt_new_scaled);

        let rem = u128::from(remaining_turns);
        let stay_total_scaled = stay_per_turn_scaled.saturating_mul(rem);
        let switch_total_scaled = if remaining_turns == 0 {
            0
        } else {
            tgt_turn1_scaled.saturating_add(tgt_later_scaled.saturating_mul(rem - 1))
        };

        let stay_cost_micros = ceil_scaled_to_micros(stay_total_scaled);
        let switch_cost_micros = ceil_scaled_to_micros(switch_total_scaled);
        let is_worth_switching = remaining_turns > 0 && switch_cost_micros < stay_cost_micros;

        let break_even_turns = if tgt_turn1_scaled <= stay_per_turn_scaled {
            Some(1)
        } else if stay_per_turn_scaled > tgt_later_scaled {
            let extra_turn1 = tgt_turn1_scaled.saturating_sub(stay_per_turn_scaled);
            let saving_per_turn = stay_per_turn_scaled.saturating_sub(tgt_later_scaled);
            let additional_turns = ceil_div(extra_turn1, saving_per_turn);
            u64::try_from(1u128.saturating_add(additional_turns)).ok()
        } else {
            None
        };

        Some(CacheSwitchEstimate {
            current_model: current_model.to_owned(),
            target_model: target_model.to_owned(),
            stay_cost_micros,
            switch_cost_micros,
            is_worth_switching,
            break_even_turns,
        })
    }

    /// Routes a complete response through the ladder, pool, and quota tracker.
    pub async fn route_complete(
        &self,
        req: LlmRequest,
        author_family: Option<&str>,
    ) -> Result<RouteOutcome<String>, LlmError> {
        self.route_complete_bulk(req, author_family, false).await
    }

    /// Routes a complete response, enforcing `BillingClass::QuotaPack` bulk-wave denial when `is_bulk_wave` is true.
    pub async fn route_complete_bulk(
        &self,
        req: LlmRequest,
        author_family: Option<&str>,
        is_bulk_wave: bool,
    ) -> Result<RouteOutcome<String>, LlmError> {
        let cancel = CancelToken::new();
        let outcome = self
            .route_inner(req, author_family, false, cancel, is_bulk_wave)
            .await?;
        let text = match outcome.value {
            RouteResult::Complete(t, _) => t,
            RouteResult::Stream(_, _) => {
                return Err(LlmError::TransportFailed {
                    detail: "unexpected stream variant for complete route".to_owned(),
                });
            }
        };
        Ok(RouteOutcome {
            value: text,
            usage: outcome.usage,
            provider: outcome.provider,
            model_id: outcome.model_id,
            account: outcome.account,
            attempts: outcome.attempts,
        })
    }

    /// Routes a stream response with cooperative cancellation and grammar checks.
    pub async fn route_stream(
        &self,
        req: LlmRequest,
        author_family: Option<&str>,
        cancel: CancelToken,
    ) -> Result<RouteOutcome<Vec<StreamChunk>>, LlmError> {
        self.route_stream_bulk(req, author_family, cancel, false)
            .await
    }

    /// Routes a stream response, enforcing `BillingClass::QuotaPack` bulk-wave denial when `is_bulk_wave` is true.
    pub async fn route_stream_bulk(
        &self,
        req: LlmRequest,
        author_family: Option<&str>,
        cancel: CancelToken,
        is_bulk_wave: bool,
    ) -> Result<RouteOutcome<Vec<StreamChunk>>, LlmError> {
        let outcome = self
            .route_inner(req, author_family, true, cancel, is_bulk_wave)
            .await?;
        let chunks = match outcome.value {
            RouteResult::Stream(c, _) => c,
            RouteResult::Complete(_, _) => {
                return Err(LlmError::TransportFailed {
                    detail: "unexpected complete variant for stream route".to_owned(),
                });
            }
        };
        Ok(RouteOutcome {
            value: chunks,
            usage: outcome.usage,
            provider: outcome.provider,
            model_id: outcome.model_id,
            account: outcome.account,
            attempts: outcome.attempts,
        })
    }

    async fn route_inner(
        &self,
        req: LlmRequest,
        author_family: Option<&str>,
        is_stream: bool,
        cancel: CancelToken,
        is_bulk_wave: bool,
    ) -> Result<RouteOutcome<RouteResult>, LlmError> {
        if cancel.is_cancelled() {
            return Err(LlmError::StreamCancelled);
        }
        let gate = AirgapLlmGate::new(self.egress_tier);
        let effective_intent = gate.route_intent(req.intent);
        if req.intent == ModelIntent::Verify && author_family.is_some_and(has_invalid_routing_chars)
        {
            return Err(LlmError::NoEligibleCandidate { intent: req.intent });
        }
        let inferred_family = author_family
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if req.intent == ModelIntent::Verify {
                    crate::StaticModelCatalog::new().family_for_model(&req.model_id)
                } else {
                    None
                }
            });
        let mut candidates = self
            .ladder
            .resolve(req.intent, self.egress_tier, inferred_family)?;
        let has_local = candidates.iter().any(|c| c.is_local);
        let any_local_offload = has_local
            && candidates.iter().any(|c| {
                !c.is_local
                    && self
                        .backpressure
                        .should_route_intent_locally(&c.provider, effective_intent)
            });
        candidates.sort_by_key(|c| {
            if c.is_local {
                u8::from(!any_local_offload)
            } else {
                match self.backpressure.state_of(&c.provider) {
                    srx_proto::QuotaBackpressureState::Red => 3,
                    srx_proto::QuotaBackpressureState::Amber if any_local_offload => 2,
                    _ => 1,
                }
            }
        });

        let mut last_root_error: Option<LlmError> = None;
        let mut attempts: u8 = 0;
        let mut wall_waited_ms: u64 = 0;
        let mut refreshed_accounts: HashSet<String> = HashSet::new();
        let mut quota_pack_exhausted = false;
        let mut spend_cap_tripped = false;

        'candidates: for candidate in &candidates {
            let is_free_local =
                candidate.is_local && candidate.billing_class == BillingClass::LocalFree;
            if spend_cap_tripped && !is_free_local {
                continue;
            }
            if attempts >= MAX_ROUTE_ATTEMPTS as u8 {
                set_root_error(
                    &mut last_root_error,
                    LlmError::RetryCapExceeded { attempts },
                );
                break;
            }
            if quota_pack_exhausted
                && !self.allow_paid_spillover
                && matches!(
                    candidate.billing_class,
                    BillingClass::MeteredPayg | BillingClass::ByokDirect
                )
            {
                continue;
            }
            if let Err(err) =
                crate::check_pack_bulk_admission(candidate.billing_class, is_bulk_wave)
            {
                set_root_error(&mut last_root_error, err);
                continue;
            }
            let trimmed_model = candidate.model_id.trim();
            if trimmed_model.is_empty() || has_invalid_routing_chars(&candidate.model_id) {
                set_root_error(
                    &mut last_root_error,
                    LlmError::TransportFailed {
                        detail: "candidate model_id contains empty or invalid routing characters"
                            .to_owned(),
                    },
                );
                continue;
            }
            if has_dynamic_aggregator_suffix(trimmed_model) && !candidate.allow_dynamic_routing {
                set_root_error(
                    &mut last_root_error,
                    LlmError::DynamicAggregatorSuffixBlocked {
                        model_id: candidate.model_id.clone(),
                    },
                );
                continue;
            }
            let class = candidate.is_local.then_some(RuntimeClass::SupervisedAirgap);
            if let Err(err) =
                gate.check_remote_allowed(effective_intent, class, MeshPrivateScope::LocalOnly)
            {
                set_root_error(&mut last_root_error, err);
                continue;
            }

            if !self
                .handle_quota_decision(
                    &candidate.provider,
                    &mut wall_waited_ms,
                    &mut last_root_error,
                    &cancel,
                )
                .await?
            {
                continue;
            }

            let transport = if candidate.is_local {
                if let Some(local) = self.local_transport.as_deref() {
                    local
                } else if self.egress_tier == EgressTier::AirgapLocal
                    || effective_intent == ModelIntent::LocalPrivate
                {
                    set_root_error(&mut last_root_error, LlmError::AirgapBlocked);
                    continue;
                } else {
                    self.transport.as_ref()
                }
            } else {
                self.transport.as_ref()
            };

            let mut tried_accounts: HashSet<String> = HashSet::new();

            'rotations: for _rot in 0..MAX_POOL_ROTATIONS_PER_CANDIDATE {
                if cancel.is_cancelled() {
                    return Err(LlmError::StreamCancelled);
                }
                if attempts >= MAX_ROUTE_ATTEMPTS as u8 {
                    set_root_error(
                        &mut last_root_error,
                        LlmError::RetryCapExceeded { attempts },
                    );
                    break 'candidates;
                }

                let account_guard = match self
                    .pool
                    .select(&candidate.provider, candidate.strategy, req.prefix_hash)
                    .await
                {
                    Ok(acct) => acct,
                    Err(err) => {
                        set_root_error(&mut last_root_error, err);
                        break;
                    }
                };
                let account = account_guard.handle().clone();

                if !tried_accounts.insert(account.0.clone()) {
                    // Pool handed back an account already tried in this candidate loop.
                    break;
                }

                let acct_quota_key = quota_key(&candidate.provider, &account);
                if !self
                    .handle_quota_decision(
                        &acct_quota_key,
                        &mut wall_waited_ms,
                        &mut last_root_error,
                        &cancel,
                    )
                    .await?
                {
                    continue;
                }

                let mut allow_same_account_retry = true;
                while allow_same_account_retry {
                    allow_same_account_retry = false;
                    if cancel.is_cancelled() {
                        return Err(LlmError::StreamCancelled);
                    }
                    if attempts >= MAX_ROUTE_ATTEMPTS as u8 {
                        set_root_error(
                            &mut last_root_error,
                            LlmError::RetryCapExceeded { attempts },
                        );
                        break 'candidates;
                    }

                    let mut candidate_req = req.clone();
                    candidate_req.model_id = candidate.model_id.clone();
                    let mut spend_guard = if let Some(ledger) = self.spend_lease.as_ref()
                        && !is_free_local
                    {
                        let est_micros = match estimate_max_request_cost_micros(
                            self.catalog.as_ref(),
                            &candidate.provider,
                            &candidate.model_id,
                            candidate_req.messages_json.len(),
                            candidate_req.max_output_tokens,
                        ) {
                            Ok(v) => v,
                            Err(err) => {
                                if req.intent == ModelIntent::Verify
                                    || !ledger.allow_local_fallback()
                                {
                                    return Err(err);
                                }
                                set_root_error(&mut last_root_error, err);
                                spend_cap_tripped = true;
                                break 'rotations;
                            }
                        };
                        let req_id_hex = hex_lower_bytes(&req.idempotency_key.0);
                        let leg_id = format!(
                            "{req_id_hex}:{}:{}",
                            attempts.saturating_add(1),
                            candidate.model_id
                        );
                        let target_id = format!("spend-lease:{}", ledger.lease().lease_id);
                        match ledger.reserve(
                            &leg_id,
                            &req_id_hex,
                            &target_id,
                            est_micros,
                            (self.now_ns_fn)(),
                        ) {
                            Ok(guard) => Some(guard),
                            Err(
                                err @ (LlmError::SpendLeaseExceeded { .. }
                                | LlmError::SpendLeaseExpired { .. }),
                            ) => {
                                if req.intent == ModelIntent::Verify
                                    || !ledger.allow_local_fallback()
                                {
                                    return Err(err);
                                }
                                set_root_error(&mut last_root_error, err);
                                spend_cap_tripped = true;
                                break 'rotations;
                            }
                            Err(other) => return Err(other),
                        }
                    } else {
                        None
                    };
                    attempts = attempts.saturating_add(1);

                    let call_result = if is_stream {
                        match transport
                            .stream(&account, candidate_req.clone(), cancel.clone())
                            .await
                        {
                            Ok(mut rx) => {
                                let mut chunks = Vec::new();
                                let mut usage = LlmUsage {
                                    input_tokens: 0,
                                    cached_input_tokens: 0,
                                    cache_creation_input_tokens: 0,
                                    output_tokens: 0,
                                    cache_miss_reason: None,
                                    estimated_usd_micros: 0,
                                };
                                let mut stream_err = None;
                                let mut stream_bytes: usize = 0;
                                loop {
                                    let next_item = tokio::select! {
                                        biased;
                                        _ = cancel.cancelled() => {
                                            stream_err = Some(LlmError::StreamCancelled);
                                            break;
                                        }
                                        item = rx.recv() => item,
                                    };
                                    let Some(item) = next_item else {
                                        break;
                                    };
                                    match item {
                                        Ok(chunk) => {
                                            stream_bytes =
                                                stream_bytes.saturating_add(chunk.text_delta.len());
                                            if chunks.len() >= MAX_STREAM_CHUNKS
                                                || stream_bytes > MAX_STREAM_TEXT_BYTES
                                            {
                                                stream_err = Some(LlmError::TransportFailed {
                                                    detail: "stream response exceeded chunk or byte limit"
                                                        .to_owned(),
                                                });
                                                break;
                                            }
                                            if let Some(u) = chunk.usage.clone() {
                                                crate::sse::merge_stream_usage(&mut usage, &u);
                                            }
                                            chunks.push(chunk);
                                        }
                                        Err(e) => {
                                            stream_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                                match stream_err {
                                    Some(e) => Err(e),
                                    None => Ok(RouteResult::Stream(chunks, usage)),
                                }
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        transport
                            .complete(&account, candidate_req.clone())
                            .await
                            .map(|(text, usage)| RouteResult::Complete(text, usage))
                    };

                    match call_result {
                        Ok(payload) => {
                            let mut usage = match &payload {
                                RouteResult::Complete(_, u) => u.clone(),
                                RouteResult::Stream(_, u) => u.clone(),
                            };
                            let was_estimated = usage.estimated_usd_micros == 0;
                            if was_estimated {
                                usage.estimated_usd_micros = estimate_cost_micros_for_provider(
                                    self.catalog.as_ref(),
                                    &candidate.provider,
                                    &candidate.model_id,
                                    usage.input_tokens,
                                    usage.cached_input_tokens,
                                    usage.cache_creation_input_tokens,
                                    usage.output_tokens,
                                );
                            }
                            if let Some(guard) = spend_guard.take() {
                                guard.settle(
                                    usage.estimated_usd_micros,
                                    was_estimated,
                                    (self.now_ns_fn)(),
                                )?;
                            }
                            match &payload {
                                RouteResult::Complete(text, _) => {
                                    GrammarValidator::validate(&candidate_req.grammar, text)?;
                                }
                                RouteResult::Stream(chunks, _) => {
                                    let combined = concat_monotonic_chunks(chunks)?;
                                    GrammarValidator::validate(&candidate_req.grammar, &combined)?;
                                }
                            }

                            let _ = self.pool.report_status(&account, 200, None).await;
                            self.record_cache_attribution(
                                &req,
                                &candidate.provider,
                                &account,
                                &mut usage,
                            );

                            return Ok(RouteOutcome {
                                value: payload,
                                usage,
                                provider: candidate.provider.clone(),
                                model_id: candidate.model_id.clone(),
                                account,
                                attempts,
                            });
                        }
                        Err(err @ (LlmError::GrammarRejected | LlmError::StreamCancelled)) => {
                            return Err(err);
                        }
                        Err(LlmError::PermissionDenied { status: 401 }) => {
                            let _ = self.pool.report_status(&account, 401, None).await;
                            if refreshed_accounts.insert(account.0.clone())
                                && self.pool.refresh_once(&account).await.is_ok()
                                && attempts < MAX_ROUTE_ATTEMPTS as u8
                            {
                                allow_same_account_retry = true;
                                continue;
                            }
                            set_root_error(
                                &mut last_root_error,
                                LlmError::PermissionDenied { status: 401 },
                            );
                        }
                        Err(LlmError::PermissionDenied { status: 403 }) => {
                            let _ = self.pool.report_status(&account, 403, None).await;
                            set_root_error(
                                &mut last_root_error,
                                LlmError::PermissionDenied { status: 403 },
                            );
                        }
                        Err(LlmError::BillingExhausted) => {
                            let _ = self.pool.report_status(&account, 402, None).await;
                            set_root_error(&mut last_root_error, LlmError::BillingExhausted);
                        }
                        Err(LlmError::QuotaWindowExhausted {
                            window,
                            reset_at_ns,
                        }) => {
                            let now_ns = (self.now_ns_fn)();
                            let reset_after_ms =
                                ((reset_at_ns.saturating_sub(now_ns).max(1) as u128)
                                    .div_ceil(1_000_000))
                                .min(u128::from(u64::MAX)) as u64;
                            let _ = self
                                .pool
                                .report_quota_window_exhausted(&account, window, reset_after_ms)
                                .await;
                            if candidate.billing_class == BillingClass::QuotaPack {
                                quota_pack_exhausted = true;
                            }
                            set_root_error(
                                &mut last_root_error,
                                LlmError::QuotaWindowExhausted {
                                    window,
                                    reset_at_ns,
                                },
                            );
                        }
                        Err(LlmError::RateLimited { retry_after_ms }) => {
                            let _ = self
                                .pool
                                .report_status(&account, 429, Some(retry_after_ms))
                                .await;
                            self.quota
                                .record_retry_after(&acct_quota_key, retry_after_ms);
                            set_root_error(
                                &mut last_root_error,
                                LlmError::RateLimited { retry_after_ms },
                            );
                        }
                        Err(LlmError::AirgapBlocked) => {
                            set_root_error(&mut last_root_error, LlmError::AirgapBlocked);
                            break;
                        }
                        Err(err @ LlmError::RouteAttestationInvalid { .. }) => {
                            return Err(err);
                        }
                        Err(other) => {
                            set_root_error(&mut last_root_error, other);
                        }
                    }
                }
            }
        }

        Err(last_root_error.unwrap_or(LlmError::NoEligibleCandidate {
            intent: effective_intent,
        }))
    }

    async fn handle_quota_decision(
        &self,
        key: &str,
        wall_waited_ms: &mut u64,
        last_root_error: &mut Option<LlmError>,
        cancel: &CancelToken,
    ) -> Result<bool, LlmError> {
        match self.quota.evaluate(key) {
            QuotaDecision::Allow => Ok(true),
            QuotaDecision::Pause { wait_ms, .. } => {
                if wall_waited_ms.saturating_add(wait_ms) > MAX_RETRY_WALL_MS {
                    set_root_error(
                        last_root_error,
                        LlmError::RateLimited {
                            retry_after_ms: wait_ms,
                        },
                    );
                    return Ok(false);
                }
                if wait_ms > 0 {
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(LlmError::StreamCancelled),
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                    *wall_waited_ms = wall_waited_ms.saturating_add(wait_ms);
                }
                Ok(true)
            }
            QuotaDecision::Fallback { wait_ms, .. } => {
                set_root_error(
                    last_root_error,
                    LlmError::RateLimited {
                        retry_after_ms: wait_ms.unwrap_or(0),
                    },
                );
                Ok(false)
            }
        }
    }

    fn record_cache_attribution(
        &self,
        req: &LlmRequest,
        provider: &str,
        account: &AccountHandle,
        usage: &mut LlmUsage,
    ) {
        let now_ns = (self.now_ns_fn)();
        let mut table = self.affinity.lock().unwrap_or_else(|e| e.into_inner());
        let prev = table.get(&req.session.0).cloned();

        let reason = if req.cache_retention == CacheRetention::None {
            Some(CacheMissReason::CacheRetentionNone)
        } else if let Some(prev_entry) = &prev {
            if prev_entry.prefix_hash != req.prefix_hash {
                Some(CacheMissReason::PrefixChanged)
            } else if prev_entry.provider != provider || prev_entry.account != *account {
                Some(CacheMissReason::AccountRotated)
            } else if now_ns.saturating_sub(prev_entry.last_used_ns) >= self.cache_ttl_ns {
                Some(CacheMissReason::TtlExpired)
            } else if usage.input_tokens > 0 && usage.cached_input_tokens == 0 {
                Some(CacheMissReason::ProviderEvicted)
            } else {
                usage.cache_miss_reason
            }
        } else {
            usage.cache_miss_reason
        };
        usage.cache_miss_reason = reason;

        // Transient CacheRetention::None calls must not overwrite warm-cache affinity.
        if req.cache_retention == CacheRetention::None {
            return;
        }

        if !table.contains_key(&req.session.0) {
            while table.len() >= MAX_TRACKED_SESSIONS {
                let oldest = table
                    .iter()
                    .min_by_key(|(sid, entry)| (entry.last_used_ns, *sid))
                    .map(|(sid, _)| *sid);
                let Some(evict_id) = oldest else {
                    break;
                };
                table.remove(&evict_id);
            }
        }
        table.insert(
            req.session.0,
            SessionAffinity {
                prefix_hash: req.prefix_hash,
                provider: provider.to_owned(),
                account: account.clone(),
                last_used_ns: now_ns,
            },
        );
    }
}

/// Estimates request cost in micro-USD with integer ceiling division.
pub fn estimate_cost_micros(
    catalog: &dyn ModelCatalog,
    model_id: &str,
    input_tokens: u32,
    cached_input_tokens: u32,
    output_tokens: u32,
) -> u64 {
    estimate_cost_micros_with_cache_write(
        catalog,
        model_id,
        input_tokens,
        cached_input_tokens,
        0,
        output_tokens,
    )
}

/// Estimates request cost in micro-USD including cache-write surcharge (`1.25x`).
///
/// Handles both OpenAI-style inclusive `input_tokens` (`cached + write <= input`) and
/// Anthropic-style exclusive `input_tokens` when `cached + write > input`.
pub fn estimate_cost_micros_with_cache_write(
    catalog: &dyn ModelCatalog,
    model_id: &str,
    input_tokens: u32,
    cached_input_tokens: u32,
    cache_creation_input_tokens: u32,
    output_tokens: u32,
) -> u64 {
    compute_cost_micros_with_semantics(
        catalog,
        model_id,
        input_tokens,
        cached_input_tokens,
        cache_creation_input_tokens,
        output_tokens,
        false,
    )
}

/// Estimates request cost in micro-USD using provider-specific `input_tokens` semantics.
///
/// Anthropic and AWS Bedrock Converse report `input_tokens` exclusively of cached read
/// and cache write tokens, even when `cached + write <= input`.
pub fn estimate_cost_micros_for_provider(
    catalog: &dyn ModelCatalog,
    provider: &str,
    model_id: &str,
    input_tokens: u32,
    cached_input_tokens: u32,
    cache_creation_input_tokens: u32,
    output_tokens: u32,
) -> u64 {
    let exclusive_input = provider.eq_ignore_ascii_case("anthropic")
        || provider.eq_ignore_ascii_case("amazon-bedrock")
        || provider.eq_ignore_ascii_case("bedrock");
    compute_cost_micros_with_semantics(
        catalog,
        model_id,
        input_tokens,
        cached_input_tokens,
        cache_creation_input_tokens,
        output_tokens,
        exclusive_input,
    )
}

fn compute_cost_micros_with_semantics(
    catalog: &dyn ModelCatalog,
    model_id: &str,
    input_tokens: u32,
    cached_input_tokens: u32,
    cache_creation_input_tokens: u32,
    output_tokens: u32,
    exclusive_input: bool,
) -> u64 {
    let Some((in_price, out_price)) = catalog.price_micros_per_mtok(model_id) else {
        return 0;
    };
    if in_price == 0 && out_price == 0 {
        return 0;
    }
    let total_cache =
        u64::from(cached_input_tokens).saturating_add(u64::from(cache_creation_input_tokens));
    let (uncached, cached, write) = if exclusive_input || total_cache > u64::from(input_tokens) {
        (
            u128::from(input_tokens),
            u128::from(cached_input_tokens),
            u128::from(cache_creation_input_tokens),
        )
    } else {
        let c = u128::from(cached_input_tokens);
        let w = u128::from(cache_creation_input_tokens);
        let u = u128::from(input_tokens).saturating_sub(c.saturating_add(w));
        (u, c, w)
    };
    let in_p = u128::from(in_price);
    let out_p = u128::from(out_price);
    let scaled = cached
        .saturating_mul(in_p)
        .saturating_mul(u128::from(DEFAULT_CACHED_INPUT_DISCOUNT_BPS))
        .saturating_add(
            write
                .saturating_mul(in_p)
                .saturating_mul(u128::from(DEFAULT_CACHE_WRITE_SURCHARGE_BPS)),
        )
        .saturating_add(uncached.saturating_mul(in_p).saturating_mul(10_000))
        .saturating_add(
            u128::from(output_tokens)
                .saturating_mul(out_p)
                .saturating_mul(10_000),
        );
    let micros = ceil_scaled_to_micros(scaled);
    micros.min(u128::from(u64::MAX)) as u64
}

fn concat_monotonic_chunks(chunks: &[StreamChunk]) -> Result<String, LlmError> {
    let mut prev_seq: Option<u64> = None;
    let mut saw_done = false;
    let mut out = String::new();
    for chunk in chunks {
        if saw_done {
            return Err(LlmError::TransportFailed {
                detail: "stream chunk received after done marker".to_owned(),
            });
        }
        if let Some(prev) = prev_seq
            && chunk.seq <= prev
        {
            return Err(LlmError::TransportFailed {
                detail: "non-monotonic stream chunk sequence".to_owned(),
            });
        }
        prev_seq = Some(chunk.seq);
        saw_done = chunk.done;
        out.push_str(&chunk.text_delta);
    }
    Ok(out)
}

fn error_rank(err: &LlmError) -> u8 {
    match err {
        LlmError::AirgapBlocked | LlmError::RouteAttestationInvalid { .. } => 5,
        LlmError::BillingExhausted => 4,
        LlmError::PermissionDenied { .. } => 3,
        LlmError::RateLimited { .. } => 2,
        LlmError::PoolExhausted { .. } => 0,
        _ => 1,
    }
}

fn set_root_error(slot: &mut Option<LlmError>, next: LlmError) {
    if let Some(existing) = slot.as_ref()
        && error_rank(existing) >= error_rank(&next)
    {
        return;
    }
    *slot = Some(next);
}

fn ceil_div(num: u128, den: u128) -> u128 {
    if num == 0 || den == 0 {
        return 0;
    }
    (num.saturating_add(den - 1)) / den
}

fn ceil_scaled_to_micros(scaled: u128) -> u128 {
    ceil_div(scaled, SCALE_PER_MTOK_BPS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GrammarConstraint, StaticModelCatalog, StickyCredentialPool, TokenRefresher};
    use async_trait::async_trait;
    use srx_proto::{ContentDigest, IdempotencyKey, SessionId};
    use tokio::sync::mpsc;

    struct DummyRefresher;

    #[async_trait]
    impl TokenRefresher for DummyRefresher {
        async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            Ok(())
        }
    }

    struct HangingStreamTransport;

    #[async_trait]
    impl LlmTransport for HangingStreamTransport {
        async fn complete(
            &self,
            _account: &AccountHandle,
            _req: LlmRequest,
        ) -> Result<(String, LlmUsage), LlmError> {
            Ok((
                "ok".to_owned(),
                LlmUsage {
                    input_tokens: 1,
                    cached_input_tokens: 0,
                    cache_creation_input_tokens: 0,
                    output_tokens: 1,
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                },
            ))
        }

        async fn stream(
            &self,
            _account: &AccountHandle,
            _req: LlmRequest,
            _cancel: CancelToken,
        ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let _keep_open = tx;
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
            Ok(rx)
        }

        async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
            Ok(())
        }
    }

    fn make_req(intent: ModelIntent) -> LlmRequest {
        LlmRequest {
            session: SessionId([1u8; 16]),
            idempotency_key: IdempotencyKey([2u8; 16]),
            prefix_hash: BlobDigest(ContentDigest([3u8; 32])),
            model_id: "gpt-5".to_owned(),
            intent,
            cache_retention: CacheRetention::Default,
            grammar: GrammarConstraint::None,
            max_output_tokens: 32,
            messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
            declassification_receipt_b64: None,
            upstream_host: None,
            upstream_scheme: None,
            upstream_path: None,
            wire_protocol: None,
            trace_ctx: None,
        }
    }

    #[test]
    fn verify_resolve_blocks_padded_blank_and_invisible_family_bypasses() {
        let ladder = FallbackLadder::default_ladder().with_candidates(
            ModelIntent::Verify,
            vec![
                RouteCandidate::new("openai", "gpt-5", " gpt ", false),
                RouteCandidate::new("openai", "gpt-5-mini", "", false),
                RouteCandidate::new("openai", "gpt-5-bidi", "gpt\u{200B}", false),
                RouteCandidate::new("anthropic", "claude-sonnet-4", "claude", false),
            ],
        );

        let resolved = ladder.resolve(ModelIntent::Verify, EgressTier::InternetRelay, Some("gpt"));
        assert!(resolved.is_ok());
        if let Ok(list) = resolved {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].family, "claude");
        }

        assert!(matches!(
            ladder.resolve(
                ModelIntent::Verify,
                EgressTier::InternetRelay,
                Some("gpt\u{200B}"),
            ),
            Err(LlmError::NoEligibleCandidate {
                intent: ModelIntent::Verify
            })
        ));
    }

    #[test]
    fn select_route_and_donor_hold_reject_whitespace_and_control_injection() {
        for bad_ep in [
            "   ",
            "http://peer:8080\r\nX-Inject: 1",
            "http://peer:8080/\u{202E}bad",
            "http://peer:8080 with space",
        ] {
            let d = select_route(
                ModelIntent::Standard,
                EgressTier::LanVpnMesh,
                None,
                false,
                Some(bad_ep),
                StandardProfile::Hybrid,
                MeshPrivateScope::LocalOnly,
            );
            assert!(
                matches!(d, RouteDecision::Deny(_)),
                "expected Deny for {bad_ep:?}"
            );
        }

        let (_, msg) = donor_preemption_hold("qwen\x1b[31m\u{202E}\u{E0001}");
        assert!(!msg.contains('\x1b'));
        assert!(!msg.contains('\u{202E}'));
        assert!(!msg.contains('\u{E0001}'));
    }

    #[tokio::test]
    async fn router_blocks_padded_dynamic_suffix_and_honours_stream_cancel() {
        let pool = Arc::new(StickyCredentialPool::new(Arc::new(DummyRefresher)));
        pool.add_account("openai", AccountHandle("acct-1".to_owned()), 1)
            .await;
        let ladder = FallbackLadder::default_ladder().with_candidates(
            ModelIntent::Standard,
            vec![RouteCandidate::new("openai", "gpt-5:auto ", "gpt", false)],
        );
        let router = LlmRouter::new(
            Arc::new(StaticModelCatalog::new()),
            pool.clone(),
            Arc::new(HangingStreamTransport),
            Arc::new(QuotaTracker::default()),
            ladder,
            EgressTier::InternetRelay,
        );

        let err = router
            .route_complete(make_req(ModelIntent::Standard), None)
            .await;
        assert!(matches!(
            err,
            Err(LlmError::DynamicAggregatorSuffixBlocked { .. })
        ));

        let stream_ladder = FallbackLadder::default_ladder().with_candidates(
            ModelIntent::Standard,
            vec![RouteCandidate::new("openai", "gpt-5", "gpt", false)],
        );
        let stream_router = LlmRouter::new(
            Arc::new(StaticModelCatalog::new()),
            pool,
            Arc::new(HangingStreamTransport),
            Arc::new(QuotaTracker::default()),
            stream_ladder,
            EgressTier::InternetRelay,
        );
        let cancel = CancelToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancel_trigger.cancel();
        });
        let stream_res = stream_router
            .route_stream(make_req(ModelIntent::Standard), None, cancel)
            .await;
        assert!(matches!(stream_res, Err(LlmError::StreamCancelled)));
    }
}
