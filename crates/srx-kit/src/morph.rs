//! Pure-data, domain-free adaptive fidelity policy engine (`design/morph.md`).
//!
//! All state transitions use deterministic integer arithmetic (`u16` basis points and
//! microsecond durations) with zero `#[repr(C)]`, zero GPU dependencies, and zero ADE
//! domain imports so the module can migrate to `SharbhDev/prangri` in Stage 2.

use serde::{Deserialize, Serialize};
pub use srx_proto::FidelityProfile;
use std::collections::VecDeque;

/// Default display refresh rate in millihertz (`60 Hz`) used when probing reports `0`.
pub const DEFAULT_REFRESH_MHZ: u32 = 60_000;
/// Maximum refresh rate (Hz) at which `BackdropMode::Auto` enables compositor vibrancy.
pub const BACKDROP_VIBRANCY_MAX_HZ: u32 = 144;
/// Full effect mix in fixed-point basis points (`10_000 bps = 100%`).
pub const EFFECT_MIX_FULL_BPS: u16 = 10_000;
/// Integer EWMA weight (`0.25 = 2_500 bps`) applied to active-render P95 frame times.
pub const EWMA_WEIGHT_BPS: u64 = 2_500;
/// Active-render sliding window duration in milliseconds.
pub const WINDOW_MS: u64 = 750;
/// Sustained active-render frame-miss duration before soft demotion (ms).
pub const SUSTAINED_MISS_MS: u64 = 250;
/// Minimum active-render stability duration before automatic step-up (ms).
pub const STABILITY_STEP_UP_MS: u64 = 5_000;
/// Base step-up cooldown duration after a frame-miss demotion (ms).
pub const BASE_COOLDOWN_MS: u64 = 30_000;
/// Sliding window for counting repeated demotions to escalate backoff (ms).
pub const BACKOFF_WINDOW_MS: u64 = 120_000;
/// Soft cross-fade duration for non-critical fidelity changes (ms, `<= 300 ms`).
pub const SOFT_FADE_MS: u16 = 250;
/// Maximum finite settle horizon for active visual transitions (ms).
pub const MAX_MOTION_HORIZON_MS: u16 = 300;
/// Minimum interval between non-critical visual transitions (`<= 3 Hz`, WCAG 2.3.1).
pub const NON_CRITICAL_RATE_LIMIT_MS: u64 = 350;
/// Maximum RAM pressure threshold (`< 1,536 MiB`) triggering immediate drop.
pub const CRITICAL_AVAILABLE_RAM_BYTES: u64 = 1_536 * 1024 * 1024;
/// Elevated RAM pressure threshold (`< 3,072 MiB`) triggering soft drop.
pub const ELEVATED_AVAILABLE_RAM_BYTES: u64 = 3_072 * 1024 * 1024;
/// Critical Linux PSI threshold (`25% = 2_500 bps`).
pub const CRITICAL_PSI_BPS: u16 = 2_500;
/// Elevated Linux PSI threshold (`5% = 500 bps`).
pub const ELEVATED_PSI_BPS: u16 = 500;
/// Maximum retained `MorphTransitionRecord` entries drained into `SrxCapRing`.
pub const MAX_MORPH_TRANSITION_RECORDS: usize = 10;
/// Maximum retained active frame-time samples inside the sliding hysteresis window.
pub const MAX_FRAME_SAMPLES: usize = 512;

/// Immutable `{ min, max }` [`FidelityProfile`] span declared by a host binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierRange {
    pub min: FidelityProfile,
    pub max: FidelityProfile,
}

impl TierRange {
    /// Creates a bounded range; clamps `max` upward to `min` when inverted.
    pub const fn new(min: FidelityProfile, max: FidelityProfile) -> Self {
        let hi = if (max as u8) < (min as u8) { min } else { max };
        Self { min, max: hi }
    }

    /// Clamps `profile` strictly inside `[self.min, self.max]`.
    pub const fn clamp(self, profile: FidelityProfile) -> FidelityProfile {
        if (profile as u8) < (self.min as u8) {
            self.min
        } else if (profile as u8) > (self.max as u8) {
            self.max
        } else {
            profile
        }
    }
}

/// Window-creation-latched backdrop appearance policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BackdropMode {
    #[default]
    Auto,
    Vibrancy,
    Opaque,
}

impl BackdropMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Vibrancy => "vibrancy",
            Self::Opaque => "opaque",
        }
    }
}

/// Per-signal probe health status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProbeHealth {
    Live,
    Degraded,
    #[default]
    Unsupported,
}

/// Classified GPU adapter kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GpuAdapterKind {
    Discrete,
    Integrated,
    Unified,
    Virtual,
    Software,
    #[default]
    Unknown,
}

/// Host power delivery state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PowerSource {
    Ac,
    Battery,
    LowPower,
    #[default]
    Unknown,
}

/// Host thermal throttle level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThermalLevel {
    Nominal,
    Fair,
    Serious,
    Critical,
    #[default]
    Unknown,
}

/// Classified session locality.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RemoteKind {
    Local,
    Ssh,
    Rdp,
    VirtualDisplay,
    #[default]
    Unknown,
}

/// Closed audited shader pass catalog (`None` in Phase A `v0.1.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShaderPassId {
    #[default]
    None,
}

/// Reason a fidelity profile was capped below `TierRange::max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClampReason {
    MemoryCritical,
    ThermalSerious,
    BatterySaver,
    LlmYield,
    FrameDeadlineMiss,
    SoftwareRasterizer,
    RemoteSession,
    ReducedMotion,
    ReducedTransparency,
    HighContrast,
    TrueBlackOled,
    UnverifiedCompositor,
    OrgMdmCap,
    UserPin,
}

/// Per-signal probe health map carried in [`HostCapabilitySnapshot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeHealthMap {
    pub display: ProbeHealth,
    pub gpu: ProbeHealth,
    pub memory: ProbeHealth,
    pub power: ProbeHealth,
    pub thermal: ProbeHealth,
    pub remote: ProbeHealth,
    pub accessibility: ProbeHealth,
}

impl ProbeHealthMap {
    /// Returns a map where every signal reports [`ProbeHealth::Live`].
    pub const fn all_live() -> Self {
        Self {
            display: ProbeHealth::Live,
            gpu: ProbeHealth::Live,
            memory: ProbeHealth::Live,
            power: ProbeHealth::Live,
            thermal: ProbeHealth::Live,
            remote: ProbeHealth::Live,
            accessibility: ProbeHealth::Live,
        }
    }
}

/// Generic pressure event consumed by [`MorphPolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPressureEvent {
    pub seq: u64,
    pub psi_some_avg10_bps: u16,
    pub available_bytes: u64,
    pub llm_active: bool,
}

/// Generic Phase-B yield signal consumed by future reclaimable effect targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct YieldSignal {
    pub seq: u64,
    pub deadline_ms: u32,
    pub target_ceiling: FidelityProfile,
}

/// Pure-data host capability snapshot for adaptive fidelity policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilitySnapshot {
    pub display_refresh_mhz: u32,
    pub vrr_capable: Option<bool>,
    pub oled_panel_hint: Option<bool>,
    pub gpu_kind: GpuAdapterKind,
    pub supports_verified_backdrop_blur: bool,
    pub total_ram_bytes: Option<u64>,
    pub available_ram_bytes: Option<u64>,
    pub vram_budget_bytes: Option<u64>,
    pub vram_usage_bytes: Option<u64>,
    pub power_source: PowerSource,
    pub thermal_state: ThermalLevel,
    pub psi_some_avg10_bps: u16,
    pub remote_session: RemoteKind,
    pub os_reduced_motion: bool,
    pub os_reduced_transparency: bool,
    pub high_contrast: bool,
    pub true_black_oled: bool,
    pub backdrop_mode: BackdropMode,
    pub max_refresh_hz: Option<u32>,
    pub org_mdm_max_fidelity: Option<FidelityProfile>,
    pub health: ProbeHealthMap,
}

impl Default for HostCapabilitySnapshot {
    fn default() -> Self {
        Self {
            display_refresh_mhz: DEFAULT_REFRESH_MHZ,
            vrr_capable: None,
            oled_panel_hint: None,
            gpu_kind: GpuAdapterKind::Unknown,
            supports_verified_backdrop_blur: false,
            total_ram_bytes: None,
            available_ram_bytes: None,
            vram_budget_bytes: None,
            vram_usage_bytes: None,
            power_source: PowerSource::Unknown,
            thermal_state: ThermalLevel::Unknown,
            psi_some_avg10_bps: 0,
            remote_session: RemoteKind::Unknown,
            os_reduced_motion: false,
            os_reduced_transparency: false,
            high_contrast: false,
            true_black_oled: false,
            backdrop_mode: BackdropMode::Auto,
            max_refresh_hz: None,
            org_mdm_max_fidelity: None,
            health: ProbeHealthMap::default(),
        }
    }
}

/// Pure-data slider model shared across desktop, TUI, and website controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MorphSliderState {
    pub auto: bool,
    pub level_pct: u8,
    pub preferred_profile: Option<FidelityProfile>,
    pub active_profile: FidelityProfile,
    pub clamped_ceiling: Option<FidelityProfile>,
    pub clamp_reason: Option<ClampReason>,
}

impl Default for MorphSliderState {
    fn default() -> Self {
        Self {
            auto: true,
            level_pct: 100,
            preferred_profile: None,
            active_profile: FidelityProfile::Balanced,
            clamped_ceiling: None,
            clamp_reason: None,
        }
    }
}

impl MorphSliderState {
    /// Resolves the user soft ceiling from `preferred_profile` or desktop `level_pct` detents.
    pub const fn user_ceiling(&self) -> Option<FidelityProfile> {
        if self.auto {
            return None;
        }
        if let Some(p) = self.preferred_profile {
            return Some(p);
        }
        if self.level_pct < 25 {
            Some(FidelityProfile::Flat)
        } else if self.level_pct < 75 {
            Some(FidelityProfile::Balanced)
        } else {
            Some(FidelityProfile::Full)
        }
    }
}

/// Output intent computed by [`MorphPolicyEngine::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectIntent {
    pub profile: FidelityProfile,
    pub effect_mix_bps: u16,
    pub blur_enabled: bool,
    pub shadow_enabled: bool,
    pub motion_horizon_ms: u16,
    pub shader_pass: ShaderPassId,
}

/// Bounded transition record pinned inside `SrxCapRing` without rate-limit loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MorphTransitionRecord {
    pub from: FidelityProfile,
    pub to: FidelityProfile,
    pub reason: Option<ClampReason>,
    pub cooldown_ms: u64,
    pub reported_display_hz: u32,
    pub active_pacing_hz: u32,
    pub p99_frame_us: u64,
    pub frames_missed_deadline: u32,
    pub timestamp_ms: u64,
}

/// Computes the VRR smoothness-floor target frame budget in microseconds.
pub fn target_budget_us(refresh_mhz: u32) -> u64 {
    let effective = if refresh_mhz == 0 {
        DEFAULT_REFRESH_MHZ
    } else {
        refresh_mhz
    };
    (1_000_000_000u64 / u64::from(effective)).clamp(4_170, 16_670)
}

/// Resolves whether compositor vibrancy should be latched at window creation.
pub fn resolve_backdrop_vibrancy(
    mode: BackdropMode,
    display_refresh_mhz: u32,
    max_refresh_hz: Option<u32>,
    profile: FidelityProfile,
    supports_verified_backdrop_blur: bool,
) -> bool {
    if profile != FidelityProfile::Full || !supports_verified_backdrop_blur {
        return false;
    }
    match mode {
        BackdropMode::Opaque => false,
        BackdropMode::Vibrancy => true,
        BackdropMode::Auto => {
            let eff_mhz = if display_refresh_mhz == 0 {
                DEFAULT_REFRESH_MHZ
            } else {
                display_refresh_mhz
            };
            let display_hz = (eff_mhz / 1_000).max(1);
            let capped_hz = max_refresh_hz.map_or(display_hz, |cap| display_hz.min(cap.max(1)));
            capped_hz <= BACKDROP_VIBRANCY_MAX_HZ
        }
    }
}

/// Deterministic, integer-only adaptive fidelity state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MorphPolicyEngine {
    tier_range: TierRange,
    current_profile: FidelityProfile,
    samples: VecDeque<(u64, u64)>,
    ewma_p95_us: u64,
    miss_started_ms: Option<u64>,
    stable_started_ms: Option<u64>,
    demotion_timestamps_ms: VecDeque<u64>,
    backoff_step: u8,
    cooldown_until_ms: u64,
    session_latched: bool,
    last_transition_ms: Option<u64>,
    frames_missed_deadline: u32,
    pending_transitions: Vec<MorphTransitionRecord>,
}

impl MorphPolicyEngine {
    /// Creates a policy engine starting conservatively inside `tier_range`.
    pub fn new(tier_range: TierRange) -> Self {
        let initial = tier_range.clamp(FidelityProfile::Balanced);
        Self {
            tier_range,
            current_profile: initial,
            samples: VecDeque::new(),
            ewma_p95_us: 0,
            miss_started_ms: None,
            stable_started_ms: None,
            demotion_timestamps_ms: VecDeque::new(),
            backoff_step: 0,
            cooldown_until_ms: 0,
            session_latched: false,
            last_transition_ms: None,
            frames_missed_deadline: 0,
            pending_transitions: Vec::new(),
        }
    }

    /// Returns the active [`FidelityProfile`].
    pub const fn active_profile(&self) -> FidelityProfile {
        self.current_profile
    }

    /// Returns the smoothed integer EWMA P95 frame time in microseconds.
    pub const fn ewma_p95_us(&self) -> u64 {
        self.ewma_p95_us
    }

    /// Returns whether repeated frame-miss demotions latched automatic step-up off.
    pub const fn is_session_latched(&self) -> bool {
        self.session_latched
    }

    /// Resets session latch and backoff (e.g., on display/power topology change or slider edit).
    pub fn reset_backoff(&mut self) {
        self.session_latched = false;
        self.backoff_step = 0;
        self.cooldown_until_ms = 0;
        self.demotion_timestamps_ms.clear();
        self.miss_started_ms = None;
        self.stable_started_ms = None;
        self.frames_missed_deadline = 0;
    }

    /// Drains newly recorded [`MorphTransitionRecord`] entries for `SrxCapRing`.
    pub fn drain_transitions(&mut self) -> Vec<MorphTransitionRecord> {
        std::mem::take(&mut self.pending_transitions)
    }

    /// Records one active rendered frame duration in microseconds (ignore idle gaps).
    pub fn record_frame_time_us(&mut self, frame_us: u64, now_ms: u64) {
        if self.samples.back().is_some_and(|(t, _)| now_ms < *t) {
            self.samples.clear();
        }
        if self.samples.len() >= MAX_FRAME_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back((now_ms, frame_us));
        let cutoff = now_ms.saturating_sub(WINDOW_MS);
        while self.samples.front().is_some_and(|(t, _)| *t < cutoff) {
            self.samples.pop_front();
        }
        let p95 = u128::from(self.compute_percentile(95));
        let w = u128::from(EWMA_WEIGHT_BPS);
        let next = if self.ewma_p95_us == 0 {
            (w * p95) / 10_000
        } else {
            (w * p95 + (10_000 - w) * u128::from(self.ewma_p95_us)) / 10_000
        };
        self.ewma_p95_us = u64::try_from(next).unwrap_or(u64::MAX);
    }

    fn compute_percentile(&self, pct: usize) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut vals: Vec<u64> = self.samples.iter().map(|(_, v)| *v).collect();
        vals.sort_unstable();
        let idx = ((vals.len().saturating_sub(1)) * pct) / 100;
        vals[idx]
    }

    fn cooldown_for_step(step: u8) -> (u64, bool) {
        match step {
            0 => (BASE_COOLDOWN_MS, false),
            1 => (120_000, false),
            2 => (600_000, false),
            _ => (u64::MAX, true),
        }
    }

    fn push_transition(
        &mut self,
        from: FidelityProfile,
        to: FidelityProfile,
        reason: Option<ClampReason>,
        cooldown_ms: u64,
        snapshot: &HostCapabilitySnapshot,
        now_ms: u64,
    ) {
        if from == to {
            return;
        }
        let eff_mhz = if snapshot.display_refresh_mhz == 0 {
            DEFAULT_REFRESH_MHZ
        } else {
            snapshot.display_refresh_mhz
        };
        let display_hz = (eff_mhz / 1_000).max(1);
        let active_hz = snapshot
            .max_refresh_hz
            .map_or(display_hz, |cap| display_hz.min(cap.max(1)));
        let rec = MorphTransitionRecord {
            from,
            to,
            reason,
            cooldown_ms,
            reported_display_hz: display_hz,
            active_pacing_hz: active_hz,
            p99_frame_us: self.compute_percentile(99),
            frames_missed_deadline: self.frames_missed_deadline,
            timestamp_ms: now_ms,
        };
        if self.pending_transitions.len() >= MAX_MORPH_TRANSITION_RECORDS {
            self.pending_transitions.remove(0);
        }
        self.pending_transitions.push(rec);
        self.last_transition_ms = Some(now_ms);
    }

    /// Evaluates the next [`EffectIntent`] deterministically from host state and pressure events.
    pub fn evaluate(
        &mut self,
        snapshot: &HostCapabilitySnapshot,
        slider: &MorphSliderState,
        pressure: &[ExternalPressureEvent],
        now_ms: u64,
    ) -> EffectIntent {
        let latest_pressure = pressure.iter().copied().max_by_key(|p| p.seq);
        let avail_bytes = latest_pressure
            .map(|p| p.available_bytes)
            .or(snapshot.available_ram_bytes);
        let psi_bps = latest_pressure
            .map(|p| p.psi_some_avg10_bps)
            .unwrap_or(snapshot.psi_some_avg10_bps);
        let llm_active = latest_pressure.is_some_and(|p| p.llm_active);

        let mut ceiling = self.tier_range.max;
        let mut reason: Option<ClampReason> = None;
        let mut immediate = false;

        let mut apply_cap = |cap: FidelityProfile, r: ClampReason, is_imm: bool| {
            let clamped = self.tier_range.clamp(cap);
            if (clamped as u8) < (ceiling as u8)
                || (clamped == ceiling
                    && reason.is_none()
                    && (clamped as u8) < (self.tier_range.max as u8))
            {
                ceiling = clamped;
                reason = Some(r);
                immediate = immediate || is_imm;
            }
        };

        // Fail closed to <= Balanced when critical probes are missing or degraded.
        if !matches!(snapshot.health.gpu, ProbeHealth::Live)
            || !matches!(snapshot.health.memory, ProbeHealth::Live)
            || snapshot.gpu_kind == GpuAdapterKind::Unknown
        {
            apply_cap(
                FidelityProfile::Balanced,
                ClampReason::UnverifiedCompositor,
                false,
            );
        }

        if snapshot.gpu_kind == GpuAdapterKind::Software {
            apply_cap(FidelityProfile::Flat, ClampReason::SoftwareRasterizer, true);
        } else if snapshot.gpu_kind == GpuAdapterKind::Virtual {
            apply_cap(FidelityProfile::Flat, ClampReason::RemoteSession, false);
        }

        if matches!(
            snapshot.remote_session,
            RemoteKind::Ssh | RemoteKind::Rdp | RemoteKind::VirtualDisplay
        ) {
            apply_cap(FidelityProfile::Flat, ClampReason::RemoteSession, true);
        }

        if avail_bytes.is_some_and(|b| b < CRITICAL_AVAILABLE_RAM_BYTES)
            || psi_bps >= CRITICAL_PSI_BPS
        {
            apply_cap(FidelityProfile::Flat, ClampReason::MemoryCritical, true);
        } else if avail_bytes.is_some_and(|b| b < ELEVATED_AVAILABLE_RAM_BYTES)
            || psi_bps >= ELEVATED_PSI_BPS
        {
            apply_cap(
                FidelityProfile::Balanced,
                ClampReason::MemoryCritical,
                false,
            );
        }

        if matches!(
            snapshot.thermal_state,
            ThermalLevel::Serious | ThermalLevel::Critical
        ) {
            apply_cap(FidelityProfile::Flat, ClampReason::ThermalSerious, true);
        }

        if matches!(
            snapshot.power_source,
            PowerSource::Battery | PowerSource::LowPower
        ) {
            apply_cap(FidelityProfile::Balanced, ClampReason::BatterySaver, false);
        }

        if llm_active {
            apply_cap(FidelityProfile::Balanced, ClampReason::LlmYield, false);
        }

        if snapshot.os_reduced_motion {
            apply_cap(FidelityProfile::Balanced, ClampReason::ReducedMotion, true);
        }
        if snapshot.os_reduced_transparency {
            apply_cap(
                FidelityProfile::Balanced,
                ClampReason::ReducedTransparency,
                true,
            );
        }
        if snapshot.high_contrast {
            apply_cap(FidelityProfile::Flat, ClampReason::HighContrast, true);
        }
        if snapshot.true_black_oled {
            apply_cap(FidelityProfile::Balanced, ClampReason::TrueBlackOled, true);
        }
        if let Some(mdm) = snapshot.org_mdm_max_fidelity {
            apply_cap(mdm, ClampReason::OrgMdmCap, true);
        }
        if let Some(user_cap) = slider.user_ceiling() {
            apply_cap(user_cap, ClampReason::UserPin, false);
        }

        // Frame-time hysteresis (active frames only).
        let budget_us = target_budget_us(snapshot.display_refresh_mhz);
        let miss_threshold = (9_000 * budget_us) / 10_000;
        let step_up_threshold = (5_500 * budget_us) / 10_000;
        let has_samples = !self.samples.is_empty();

        let prev = self.current_profile;
        let mut next = prev;
        let mut next_reason = reason;
        let mut transition_cooldown_ms = 0;

        if (ceiling as u8) < (prev as u8) {
            let rate_ok = immediate
                || self
                    .last_transition_ms
                    .is_none_or(|t| now_ms.saturating_sub(t) >= NON_CRITICAL_RATE_LIMIT_MS);
            if rate_ok {
                next = ceiling;
                self.stable_started_ms = None;
                self.miss_started_ms = None;
            }
        } else if has_samples && self.ewma_p95_us > miss_threshold {
            self.stable_started_ms = None;
            let start = *self.miss_started_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(start) >= SUSTAINED_MISS_MS
                && (prev as u8) > (self.tier_range.min as u8)
            {
                next = match prev {
                    FidelityProfile::Full => FidelityProfile::Balanced,
                    FidelityProfile::Balanced => FidelityProfile::Flat,
                    other => other,
                };
                next = self.tier_range.clamp(next);
                next_reason = Some(ClampReason::FrameDeadlineMiss);
                self.frames_missed_deadline = self.frames_missed_deadline.saturating_add(1);
                self.miss_started_ms = None;

                let cutoff = now_ms.saturating_sub(BACKOFF_WINDOW_MS);
                while self
                    .demotion_timestamps_ms
                    .front()
                    .is_some_and(|t| *t < cutoff)
                {
                    self.demotion_timestamps_ms.pop_front();
                }
                self.demotion_timestamps_ms.push_back(now_ms);
                if self.demotion_timestamps_ms.len() >= 2 {
                    self.backoff_step = self.backoff_step.saturating_add(1);
                    self.demotion_timestamps_ms.clear();
                }
                let (cd, latched) = Self::cooldown_for_step(self.backoff_step);
                self.session_latched = latched;
                self.cooldown_until_ms = if latched {
                    u64::MAX
                } else {
                    now_ms.saturating_add(cd)
                };
                transition_cooldown_ms = cd;
            }
        } else {
            self.miss_started_ms = None;
            let eligible_target = ceiling;
            let power_ok_for_full = snapshot.power_source == PowerSource::Ac
                || (eligible_target as u8) < (FidelityProfile::Full as u8);
            let env_ok = !llm_active
                && snapshot.thermal_state == ThermalLevel::Nominal
                && !avail_bytes.is_some_and(|b| b < ELEVATED_AVAILABLE_RAM_BYTES)
                && psi_bps < ELEVATED_PSI_BPS
                && power_ok_for_full;
            let perf_ok = !has_samples || self.ewma_p95_us < step_up_threshold;

            if (eligible_target as u8) > (prev as u8)
                && !self.session_latched
                && now_ms >= self.cooldown_until_ms
                && env_ok
                && perf_ok
            {
                let start = *self.stable_started_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(start) >= STABILITY_STEP_UP_MS
                    && self
                        .last_transition_ms
                        .is_none_or(|t| now_ms.saturating_sub(t) >= NON_CRITICAL_RATE_LIMIT_MS)
                {
                    next = match prev {
                        FidelityProfile::Flat => FidelityProfile::Balanced,
                        FidelityProfile::Balanced => FidelityProfile::Full,
                        other => other,
                    };
                    next = self.tier_range.clamp(next.min(eligible_target));
                    self.stable_started_ms = None;
                }
            } else {
                self.stable_started_ms = None;
            }
        }

        if next != prev {
            self.current_profile = next;
            self.push_transition(
                prev,
                next,
                next_reason,
                transition_cooldown_ms,
                snapshot,
                now_ms,
            );
        }

        let effect_mix_bps = match self.current_profile {
            FidelityProfile::Full => EFFECT_MIX_FULL_BPS,
            FidelityProfile::Balanced => 5_000,
            FidelityProfile::Terminal | FidelityProfile::Embedded | FidelityProfile::Flat => 0,
        };
        let blur_enabled = resolve_backdrop_vibrancy(
            snapshot.backdrop_mode,
            snapshot.display_refresh_mhz,
            snapshot.max_refresh_hz,
            self.current_profile,
            snapshot.supports_verified_backdrop_blur,
        ) && !snapshot.os_reduced_transparency
            && !snapshot.high_contrast
            && !snapshot.true_black_oled;
        let shadow_enabled = matches!(
            self.current_profile,
            FidelityProfile::Balanced | FidelityProfile::Full
        ) && !snapshot.high_contrast
            && !snapshot.true_black_oled;
        let motion_horizon_ms = if snapshot.os_reduced_motion
            || matches!(
                self.current_profile,
                FidelityProfile::Terminal | FidelityProfile::Embedded | FidelityProfile::Flat
            ) {
            0
        } else {
            SOFT_FADE_MS.min(MAX_MOTION_HORIZON_MS)
        };

        EffectIntent {
            profile: self.current_profile,
            effect_mix_bps,
            blur_enabled,
            shadow_enabled,
            motion_horizon_ms,
            shader_pass: ShaderPassId::None,
        }
    }
}

fn append_vector_yaml(
    out: &mut String,
    name: &str,
    snapshot: &HostCapabilitySnapshot,
    intent: EffectIntent,
) {
    let pacing_us = target_budget_us(snapshot.display_refresh_mhz);
    out.push_str(&format!(
        "  - name: {name}\n\
         \x20   profile: {}\n\
         \x20   effect_mix_bps: {}\n\
         \x20   blur_enabled: {}\n\
         \x20   shadow_enabled: {}\n\
         \x20   motion_horizon_ms: {}\n\
         \x20   pacing_us: {pacing_us}\n",
        intent.profile.as_str(),
        intent.effect_mix_bps,
        intent.blur_enabled,
        intent.shadow_enabled,
        intent.motion_horizon_ms
    ));
}

/// Formats deterministic YAML conformance vectors for Stage-2 `Prangri` parity checks.
pub fn format_golden_vectors_yaml(
    cases: &[(
        &str,
        &HostCapabilitySnapshot,
        &MorphSliderState,
        &[ExternalPressureEvent],
        u64,
    )],
) -> String {
    let mut out = String::from("vectors:\n");
    for (name, snapshot, slider, pressure, now_ms) in cases {
        let mut engine =
            MorphPolicyEngine::new(TierRange::new(FidelityProfile::Flat, FidelityProfile::Full));
        let intent = engine.evaluate(snapshot, slider, pressure, *now_ms);
        append_vector_yaml(&mut out, name, snapshot, intent);
    }
    out
}

/// Emits the canonical 10-scenario conformance fixture covering `F0`-`F4` constraints.
pub fn canonical_golden_vectors_yaml() -> String {
    let base = HostCapabilitySnapshot {
        display_refresh_mhz: 144_000,
        vrr_capable: Some(true),
        oled_panel_hint: Some(true),
        gpu_kind: GpuAdapterKind::Discrete,
        supports_verified_backdrop_blur: true,
        total_ram_bytes: Some(32 * 1024 * 1024 * 1024),
        available_ram_bytes: Some(24 * 1024 * 1024 * 1024),
        vram_budget_bytes: Some(12 * 1024 * 1024 * 1024),
        vram_usage_bytes: Some(1024 * 1024 * 1024),
        power_source: PowerSource::Ac,
        thermal_state: ThermalLevel::Nominal,
        psi_some_avg10_bps: 0,
        remote_session: RemoteKind::Local,
        os_reduced_motion: false,
        os_reduced_transparency: false,
        high_contrast: false,
        true_black_oled: false,
        backdrop_mode: BackdropMode::Auto,
        max_refresh_hz: None,
        org_mdm_max_fidelity: None,
        health: ProbeHealthMap::all_live(),
    };
    let manual_full = MorphSliderState {
        auto: false,
        level_pct: 100,
        preferred_profile: Some(FidelityProfile::Full),
        ..MorphSliderState::default()
    };
    let auto_slider = MorphSliderState::default();
    let llm_pressure = [ExternalPressureEvent {
        seq: 1,
        psi_some_avg10_bps: 0,
        available_bytes: 24 * 1024 * 1024 * 1024,
        llm_active: true,
    }];

    let mut hz480 = base.clone();
    hz480.display_refresh_mhz = 480_000;

    let mut sw = base.clone();
    sw.gpu_kind = GpuAdapterKind::Software;
    sw.supports_verified_backdrop_blur = false;

    let mut battery = base.clone();
    battery.power_source = PowerSource::Battery;

    let mut hc = base.clone();
    hc.high_contrast = true;

    let mut oled = base.clone();
    oled.true_black_oled = true;

    let mut unknown_gpu = base.clone();
    unknown_gpu.health.gpu = ProbeHealth::Unsupported;

    let mut ssh = base.clone();
    ssh.remote_session = RemoteKind::Ssh;

    let cases: [(
        &str,
        &HostCapabilitySnapshot,
        &MorphSliderState,
        &[ExternalPressureEvent],
        bool,
    ); 10] = [
        (
            "auto_live_144hz_starts_balanced",
            &base,
            &auto_slider,
            &[],
            false,
        ),
        ("manual_144hz_full_vibrancy", &base, &manual_full, &[], true),
        ("manual_480hz_full_opaque", &hz480, &manual_full, &[], true),
        ("sw_raster_flat", &sw, &manual_full, &[], true),
        (
            "laptop_battery_saver_balanced",
            &battery,
            &manual_full,
            &[],
            true,
        ),
        ("llm_active_yield", &base, &manual_full, &llm_pressure, true),
        ("high_contrast_flat", &hc, &manual_full, &[], true),
        ("true_black_oled_balanced", &oled, &manual_full, &[], true),
        (
            "unknown_gpu_probe_fail_closed",
            &unknown_gpu,
            &manual_full,
            &[],
            true,
        ),
        ("remote_ssh_terminal_flat", &ssh, &manual_full, &[], true),
    ];

    let mut out = String::from("vectors:\n");
    for (name, snapshot, slider, pressure, settle) in cases {
        let mut engine =
            MorphPolicyEngine::new(TierRange::new(FidelityProfile::Flat, FidelityProfile::Full));
        let intent = if settle {
            let _ = engine.evaluate(snapshot, slider, pressure, 0);
            engine.evaluate(snapshot, slider, pressure, STABILITY_STEP_UP_MS + 1_000)
        } else {
            engine.evaluate(snapshot, slider, pressure, 1_000)
        };
        append_vector_yaml(&mut out, name, snapshot, intent);
    }
    out
}

/// User-configured `[surface]` fidelity profile preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceProfilePref {
    Auto,
    Fixed(FidelityProfile),
}

impl SurfaceProfilePref {
    /// Returns the canonical TOML string representation for this preference.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fixed(FidelityProfile::Terminal) => "terminal",
            Self::Fixed(FidelityProfile::Embedded) => "embedded",
            Self::Fixed(FidelityProfile::Flat) => "flat",
            Self::Fixed(FidelityProfile::Balanced) => "balanced",
            Self::Fixed(FidelityProfile::Full) => "full",
        }
    }

    /// Parses a profile slug (`auto`, `f0`..`f4`, or canonical tier name), rejecting control/BiDi chars.
    pub fn parse_loose(raw: &str) -> Option<Self> {
        if has_control_or_bidi(raw) {
            return None;
        }
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "f0" | "terminal" => Some(Self::Fixed(FidelityProfile::Terminal)),
            "f1" | "embedded" => Some(Self::Fixed(FidelityProfile::Embedded)),
            "f2" | "flat" => Some(Self::Fixed(FidelityProfile::Flat)),
            "f3" | "balanced" => Some(Self::Fixed(FidelityProfile::Balanced)),
            "f4" | "full" => Some(Self::Fixed(FidelityProfile::Full)),
            _ => None,
        }
    }
}

/// User-global `[surface]` configuration fields stored in `config.toml` (`INV-SURF-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserSurfaceConfig {
    pub profile: Option<SurfaceProfilePref>,
    pub level_pct: Option<u8>,
    pub backdrop_mode: Option<BackdropMode>,
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    })
}

fn parse_backdrop_mode_loose(raw: &str) -> Option<BackdropMode> {
    if has_control_or_bidi(raw) {
        return None;
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(BackdropMode::Auto),
        "vibrancy" => Some(BackdropMode::Vibrancy),
        "opaque" => Some(BackdropMode::Opaque),
        _ => None,
    }
}

fn strip_toml_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// Parses `[surface]` keys (`profile`, `level_pct`, `backdrop_mode`) from user-global TOML text.
#[must_use]
pub fn read_user_global_surface_config_from_text(toml_text: &str) -> UserSurfaceConfig {
    let mut cfg = UserSurfaceConfig::default();
    let mut in_surface = false;
    for raw in toml_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_surface = line[1..line.len() - 1].trim() == "surface";
            continue;
        }
        if !in_surface {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = strip_toml_quotes(v);
        if has_control_or_bidi(val) {
            continue;
        }
        match key {
            "profile" => {
                if let Some(parsed) = SurfaceProfilePref::parse_loose(val) {
                    cfg.profile = Some(parsed);
                }
            }
            "level_pct" => {
                if let Ok(pct) = val.trim().parse::<u8>()
                    && pct <= 100
                {
                    cfg.level_pct = Some(pct);
                }
            }
            "backdrop_mode" => {
                if let Some(mode) = parse_backdrop_mode_loose(val) {
                    cfg.backdrop_mode = Some(mode);
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Updates `[surface]` keys in TOML text while preserving comments, indentation, and other sections.
#[must_use]
pub fn update_surface_config_toml(existing: &str, cfg: UserSurfaceConfig) -> String {
    if cfg.profile.is_none() && cfg.level_pct.is_none() && cfg.backdrop_mode.is_none() {
        return existing.to_owned();
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_surface = false;
    let mut saw_surface = false;
    let mut wrote_profile = false;
    let mut wrote_level_pct = false;
    let mut wrote_backdrop = false;

    let flush_missing = |lines: &mut Vec<String>, wp: &mut bool, wl: &mut bool, wb: &mut bool| {
        if !*wp && let Some(profile) = cfg.profile {
            lines.push(format!("profile = \"{}\"", profile.as_str()));
            *wp = true;
        }
        if !*wl && let Some(pct) = cfg.level_pct {
            lines.push(format!("level_pct = {}", pct.min(100)));
            *wl = true;
        }
        if !*wb && let Some(mode) = cfg.backdrop_mode {
            lines.push(format!("backdrop_mode = \"{}\"", mode.as_str()));
            *wb = true;
        }
    };

    let format_kv = |raw_line: &str, key: &str, rendered_val: &str| -> String {
        let indent_len = raw_line.len().saturating_sub(raw_line.trim_start().len());
        let indent = &raw_line[..indent_len];
        let comment = raw_line
            .find('#')
            .map(|idx| format!(" {}", raw_line[idx..].trim_end()))
            .unwrap_or_default();
        format!("{indent}{key} = {rendered_val}{comment}")
    };

    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_surface {
                flush_missing(
                    &mut out_lines,
                    &mut wrote_profile,
                    &mut wrote_level_pct,
                    &mut wrote_backdrop,
                );
            }
            in_surface = trimmed[1..trimmed.len() - 1].trim() == "surface";
            if in_surface {
                saw_surface = true;
            }
            out_lines.push(raw_line.to_owned());
            continue;
        }
        if in_surface {
            let uncommented = trimmed.split('#').next().unwrap_or("").trim();
            if let Some((k, _)) = uncommented.split_once('=') {
                match k.trim() {
                    "profile" if cfg.profile.is_some() => {
                        if let Some(profile) = cfg.profile {
                            out_lines.push(format_kv(
                                raw_line,
                                "profile",
                                &format!("\"{}\"", profile.as_str()),
                            ));
                            wrote_profile = true;
                            continue;
                        }
                    }
                    "level_pct" if cfg.level_pct.is_some() => {
                        if let Some(pct) = cfg.level_pct {
                            out_lines.push(format_kv(
                                raw_line,
                                "level_pct",
                                &pct.min(100).to_string(),
                            ));
                            wrote_level_pct = true;
                            continue;
                        }
                    }
                    "backdrop_mode" if cfg.backdrop_mode.is_some() => {
                        if let Some(mode) = cfg.backdrop_mode {
                            out_lines.push(format_kv(
                                raw_line,
                                "backdrop_mode",
                                &format!("\"{}\"", mode.as_str()),
                            ));
                            wrote_backdrop = true;
                            continue;
                        }
                    }
                    _ => {}
                }
            }
        }
        out_lines.push(raw_line.to_owned());
    }

    if in_surface {
        flush_missing(
            &mut out_lines,
            &mut wrote_profile,
            &mut wrote_level_pct,
            &mut wrote_backdrop,
        );
    } else if !saw_surface {
        if !out_lines.is_empty() && out_lines.last().is_some_and(|l| !l.is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push("[surface]".to_owned());
        flush_missing(
            &mut out_lines,
            &mut wrote_profile,
            &mut wrote_level_pct,
            &mut wrote_backdrop,
        );
    }
    format!("{}\n", out_lines.join("\n"))
}

/// Returns the user-global `config.toml` path (`$XDG_CONFIG_HOME/srx/config.toml` or OS equivalent).
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn user_global_surface_config_path() -> Option<std::path::PathBuf> {
    crate::fonts::user_global_config_path()
}

/// Reads `[surface]` preferences strictly from user-global `config.toml` (`INV-SURF-02`).
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn read_user_global_surface_config() -> UserSurfaceConfig {
    let Some(config_path) = user_global_surface_config_path() else {
        return UserSurfaceConfig::default();
    };
    let Ok(raw) = crate::fonts::read_regular_nofollow_capped(
        &config_path,
        crate::fonts::MAX_USER_CONFIG_BYTES,
    ) else {
        return UserSurfaceConfig::default();
    };
    let Ok(text) = String::from_utf8(raw) else {
        return UserSurfaceConfig::default();
    };
    read_user_global_surface_config_from_text(&text)
}

/// Atomically updates `[surface]` fields in `path`, refusing symlinks and setting `0o600` on Unix.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_user_surface_config(
    path: &std::path::Path,
    cfg: UserSurfaceConfig,
) -> Result<(), String> {
    use std::path::Component;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || has_control_or_bidi(&path.to_string_lossy())
    {
        return Err("refusing unsafe config path".to_owned());
    }
    let existing = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing to write symlink or non-regular config path".to_owned());
            }
            let raw = crate::fonts::read_regular_nofollow_capped(
                path,
                crate::fonts::MAX_USER_CONFIG_BYTES,
            )
            .map_err(|_| "read config failed (oversize, symlink, or unreadable)".to_owned())?;
            String::from_utf8(raw).map_err(|e| format!("config is not valid UTF-8: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("stat config failed: {e}")),
    };
    let rendered = update_surface_config_toml(&existing, cfg);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(
                        "refusing to write config inside symlink or non-directory parent"
                            .to_owned(),
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create config dir failed: {e}"))?;
                let meta = std::fs::symlink_metadata(parent)
                    .map_err(|e| format!("stat config dir failed: {e}"))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(
                        "refusing to write config inside symlink or non-directory parent"
                            .to_owned(),
                    );
                }
            }
            Err(e) => return Err(format!("stat config dir failed: {e}")),
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.srx-tmp-{}-{seq}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = (|| -> Result<(), String> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(crate::fonts::unix_o_nofollow() | crate::fonts::unix_o_nonblock())
                .mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("open temp config failed: {e}"))?;
        let fmeta = f
            .metadata()
            .map_err(|e| format!("stat temp config failed: {e}"))?;
        if !fmeta.file_type().is_file() {
            return Err("temp config is not a regular file".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod temp config failed: {e}"))?;
        }
        f.write_all(rendered.as_bytes())
            .map_err(|e| format!("write temp config failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp config failed: {e}"))?;
        drop(f);
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err("config target changed to symlink or non-file before rename".to_owned());
        }
        std::fs::rename(&tmp_path, path).map_err(|e| format!("rename config failed: {e}"))
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Writes `[surface]` preferences atomically to the user-global `config.toml` path.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_user_global_surface_config(
    cfg: UserSurfaceConfig,
) -> Result<std::path::PathBuf, String> {
    let path = user_global_surface_config_path()
        .ok_or_else(|| "cannot resolve user-global config.toml path".to_owned())?;
    write_user_surface_config(&path, cfg)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn live_workstation() -> HostCapabilitySnapshot {
        HostCapabilitySnapshot {
            display_refresh_mhz: 144_000,
            vrr_capable: Some(true),
            oled_panel_hint: Some(true),
            gpu_kind: GpuAdapterKind::Discrete,
            supports_verified_backdrop_blur: true,
            total_ram_bytes: Some(32 * 1024 * 1024 * 1024),
            available_ram_bytes: Some(24 * 1024 * 1024 * 1024),
            vram_budget_bytes: Some(12 * 1024 * 1024 * 1024),
            vram_usage_bytes: Some(1024 * 1024 * 1024),
            power_source: PowerSource::Ac,
            thermal_state: ThermalLevel::Nominal,
            psi_some_avg10_bps: 0,
            remote_session: RemoteKind::Local,
            os_reduced_motion: false,
            os_reduced_transparency: false,
            high_contrast: false,
            true_black_oled: false,
            backdrop_mode: BackdropMode::Auto,
            max_refresh_hz: None,
            org_mdm_max_fidelity: None,
            health: ProbeHealthMap::all_live(),
        }
    }

    #[test]
    fn backdrop_auto_closes_gap_above_144hz() {
        assert!(resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            144_000,
            None,
            FidelityProfile::Full,
            true
        ));
        assert!(!resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            145_000,
            None,
            FidelityProfile::Full,
            true
        ));
        assert!(!resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            480_000,
            None,
            FidelityProfile::Full,
            true
        ));
        assert!(resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            240_000,
            Some(120),
            FidelityProfile::Full,
            true
        ));
    }

    #[test]
    fn unknown_probe_fails_closed_to_balanced_and_backoff_latches() {
        let mut engine =
            MorphPolicyEngine::new(TierRange::new(FidelityProfile::Flat, FidelityProfile::Full));
        let mut snap = live_workstation();
        snap.health.gpu = ProbeHealth::Unsupported;
        let slider = MorphSliderState::default();
        let intent = engine.evaluate(&snap, &slider, &[], 1_000);
        assert_eq!(intent.profile, FidelityProfile::Balanced);
        assert_eq!(intent.shader_pass, ShaderPassId::None);

        // Live AC workstation steps up to Full after 5 s stability.
        snap.health.gpu = ProbeHealth::Live;
        let _ = engine.evaluate(&snap, &slider, &[], 2_000);
        let up = engine.evaluate(&snap, &slider, &[], 7_500);
        assert_eq!(up.profile, FidelityProfile::Full);

        // Repeated sustained misses escalate cooldown to session-latched.
        for cycle in 0..8u64 {
            let t0 = 10_000 + cycle * 1_000;
            engine.record_frame_time_us(12_000, t0);
            engine.record_frame_time_us(12_000, t0 + 300);
            let _ = engine.evaluate(&snap, &slider, &[], t0);
            let _ = engine.evaluate(&snap, &slider, &[], t0 + 300);
            if engine.active_profile() != FidelityProfile::Full {
                // Force back up to test escalation only if not latched.
                if !engine.is_session_latched() {
                    engine.current_profile = FidelityProfile::Full;
                }
            }
        }
        assert!(engine.is_session_latched());
        assert!(!engine.drain_transitions().is_empty());
    }

    #[test]
    fn golden_vectors_yaml_is_deterministic() {
        let snap = live_workstation();
        let slider = MorphSliderState {
            auto: false,
            level_pct: 50,
            ..MorphSliderState::default()
        };
        let yaml = format_golden_vectors_yaml(&[("desktop_balanced", &snap, &slider, &[], 1_000)]);
        assert!(yaml.contains("name: desktop_balanced"));
        assert!(yaml.contains("profile: balanced"));
        assert!(yaml.contains("effect_mix_bps: 5000"));
        assert!(yaml.contains("motion_horizon_ms: 250"));
    }

    proptest! {
        #[test]
        fn proptest_no_unbounded_oscillation_under_bursty_load(
            frames in prop::collection::vec(500u64..20_000u64, 1..64)
        ) {
            let mut engine = MorphPolicyEngine::new(TierRange::new(
                FidelityProfile::Flat,
                FidelityProfile::Full,
            ));
            let snap = live_workstation();
            let slider = MorphSliderState::default();
            let mut transitions = 0usize;
            let mut prev = engine.active_profile();
            for (i, f) in frames.into_iter().enumerate() {
                let now_ms = (i as u64) * 100;
                engine.record_frame_time_us(f, now_ms);
                let intent = engine.evaluate(&snap, &slider, &[], now_ms);
                if intent.profile != prev {
                    transitions += 1;
                    prev = intent.profile;
                }
            }
            // Rate limits and cooldowns cap transitions strictly below burst count.
            prop_assert!(transitions <= 4);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn write_user_surface_config_hardens_symlinks_oversize_and_mode() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-kit-morph-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        let cfg = UserSurfaceConfig {
            profile: Some(SurfaceProfilePref::Fixed(FidelityProfile::Balanced)),
            level_pct: Some(50),
            backdrop_mode: Some(BackdropMode::Opaque),
        };
        let target = dir.join("config.toml");
        write_user_surface_config(&target, cfg)
            .unwrap_or_else(|e| panic!("write_user_surface_config: {e}"));

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read_dir: {e}"))
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".srx-tmp-"))
            .collect();
        assert!(leftovers.is_empty());

        // Traversal and control/BiDi/Tag paths rejected.
        assert!(write_user_surface_config(&dir.join("../escape.toml"), cfg).is_err());
        assert!(write_user_surface_config(&dir.join("bad\u{E0001}.toml"), cfg).is_err());
        assert!(write_user_surface_config(&dir.join("bad\u{202E}.toml"), cfg).is_err());

        // Oversize existing config rejected without clobbering.
        let big = dir.join("big.toml");
        std::fs::write(
            &big,
            vec![b'#'; crate::fonts::MAX_USER_CONFIG_BYTES as usize + 16],
        )
        .unwrap_or_else(|e| panic!("write big: {e}"));
        assert!(write_user_surface_config(&big, cfg).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let mode = std::fs::symlink_metadata(&target)
                .unwrap_or_else(|e| panic!("stat target: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let link_file = dir.join("link.toml");
            symlink(&target, &link_file).unwrap_or_else(|e| panic!("symlink file: {e}"));
            assert!(write_user_surface_config(&link_file, cfg).is_err());

            let link_dir = dir.join("linkdir");
            symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(write_user_surface_config(&link_dir.join("out.toml"), cfg).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod morph_hardening_tests {
    use super::*;

    #[test]
    fn frame_samples_stay_bounded_and_ewma_never_overflows() {
        let mut engine =
            MorphPolicyEngine::new(TierRange::new(FidelityProfile::Flat, FidelityProfile::Full));
        for _ in 0..(MAX_FRAME_SAMPLES + 128) {
            engine.record_frame_time_us(u64::MAX / 2, 1_000);
        }
        assert!(engine.samples.len() <= MAX_FRAME_SAMPLES);
        assert!(engine.ewma_p95_us() > 0);

        // Backward clock jump clears stale future samples instead of retaining unbounded entries.
        engine.record_frame_time_us(4_000, 500);
        assert_eq!(engine.samples.len(), 1);
    }

    #[test]
    fn evaluate_selects_highest_seq_pressure_and_blocks_invisible_chars() {
        let mut engine =
            MorphPolicyEngine::new(TierRange::new(FidelityProfile::Flat, FidelityProfile::Full));
        let snap = HostCapabilitySnapshot {
            gpu_kind: GpuAdapterKind::Discrete,
            power_source: PowerSource::Ac,
            thermal_state: ThermalLevel::Nominal,
            health: ProbeHealthMap::all_live(),
            ..HostCapabilitySnapshot::default()
        };
        let slider = MorphSliderState::default();
        let events = [
            ExternalPressureEvent {
                seq: 10,
                psi_some_avg10_bps: CRITICAL_PSI_BPS,
                available_bytes: 512 * 1024 * 1024,
                llm_active: false,
            },
            ExternalPressureEvent {
                seq: 2,
                psi_some_avg10_bps: 0,
                available_bytes: 32 * 1024 * 1024 * 1024,
                llm_active: false,
            },
        ];
        let intent = engine.evaluate(&snap, &slider, &events, 1_000);
        assert_eq!(intent.profile, FidelityProfile::Flat);
        assert!(SurfaceProfilePref::parse_loose("full\u{2060}").is_none());
        assert!(SurfaceProfilePref::parse_loose("full\u{2028}").is_none());
    }
}
