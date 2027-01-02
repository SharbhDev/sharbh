//! Pure-data, domain-free adaptive fidelity policy engine (`design/morph.md`).
//!
//! All state transitions use deterministic integer arithmetic (`u16` basis points and
//! microsecond durations) with zero `#[repr(C)]`, zero GPU dependencies, and zero ADE
//! domain imports so the module can migrate to `Tantrh/prangri` in Stage 2.

use serde::{Deserialize, Serialize};
pub use srx_proto::FidelityProfile;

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
/// Critical VRAM headroom threshold (`< 512 MiB` free) triggering immediate drop.
pub const CRITICAL_VRAM_FREE_BYTES: u64 = 512 * 1024 * 1024;
/// Elevated VRAM headroom threshold (`< 1,024 MiB` free) triggering soft drop.
pub const ELEVATED_VRAM_FREE_BYTES: u64 = 1_024 * 1024 * 1024;
/// Critical VRAM utilization ratio (`>= 90% = 9_000 bps`) triggering immediate drop.
pub const CRITICAL_VRAM_USAGE_BPS: u16 = 9_000;
/// Elevated VRAM utilization ratio (`>= 80% = 8_000 bps`) triggering soft drop.
pub const ELEVATED_VRAM_USAGE_BPS: u16 = 8_000;
/// Critical Linux PSI threshold (`25% = 2_500 bps`).
pub const CRITICAL_PSI_BPS: u16 = 2_500;
/// Elevated Linux PSI threshold (`5% = 500 bps`).
pub const ELEVATED_PSI_BPS: u16 = 500;
/// Maximum retained `MorphTransitionRecord` entries drained into `SrxCapRing`.
pub const MAX_MORPH_TRANSITION_RECORDS: usize = 10;
/// Number of budget-relative bins inside [`TumblingHistogram`] (`32 * u16 = 64 B`).
pub const HISTOGRAM_BINS: usize = 32;

/// Fixed-size `64 B` POD `32`-bin budget-relative frame histogram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TumblingHistogram {
    bins: [u16; HISTOGRAM_BINS],
}

impl Default for TumblingHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl TumblingHistogram {
    /// Creates a zeroed `32`-bin histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bins: [0u16; HISTOGRAM_BINS],
        }
    }

    /// Inserts one frame duration in `O(1)` using budget-relative binning (`u128`-safe).
    ///
    /// Exact on-budget frames (`frame_us == budget_us`) land in bin `15` (upper bound
    /// `== budget_us`), while any frame strictly over budget (`frame_us > budget_us`)
    /// lands in bin `16+` (upper bound `> budget_us`, fail-closed).
    pub fn record(&mut self, frame_us: u64, budget_us: u64) {
        let safe_budget = if budget_us == 0 { 1 } else { budget_us };
        let scaled = if frame_us == 0 {
            0u128
        } else {
            (u128::from(frame_us).saturating_mul(16)).saturating_sub(1) / u128::from(safe_budget)
        };
        let idx = if scaled >= (HISTOGRAM_BINS as u128) {
            HISTOGRAM_BINS - 1
        } else {
            scaled as usize
        };
        self.bins[idx] = self.bins[idx].saturating_add(1);
    }

    /// Extracts the upper-bound fail-closed `p95` duration in microseconds across `32` bins.
    #[must_use]
    pub fn p95_upper_us(&self, budget_us: u64) -> Option<u64> {
        let safe_budget = if budget_us == 0 { 1 } else { budget_us };
        let mut total = 0u64;
        for &count in &self.bins {
            total = total.saturating_add(u64::from(count));
        }
        if total == 0 {
            return None;
        }
        let target_rank = (total.saturating_mul(95)).div_ceil(100);
        let mut cum = 0u64;
        let mut chosen_bin = HISTOGRAM_BINS - 1;
        for (idx, &count) in self.bins.iter().enumerate() {
            cum = cum.saturating_add(u64::from(count));
            if cum >= target_rank {
                chosen_bin = idx;
                break;
            }
        }
        let upper = (u128::from(chosen_bin as u64 + 1).saturating_mul(u128::from(safe_budget)))
            .div_ceil(16);
        Some(if upper > u128::from(u64::MAX) {
            u64::MAX
        } else {
            upper as u64
        })
    }

    /// Resets all `32` bins to zero.
    pub fn clear(&mut self) {
        self.bins = [0u16; HISTOGRAM_BINS];
    }
}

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

/// Orthogonal display panel color space, decoupled from RAM and VRAM tiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DisplayColorSpace {
    #[default]
    Srgb,
    DisplayP3,
    HdrEdr,
}

impl DisplayColorSpace {
    /// Returns the canonical lowercase string identifier for this color space.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Srgb => "srgb",
            Self::DisplayP3 => "display-p3",
            Self::HdrEdr => "hdr-edr",
        }
    }
}

/// Separates renderable capability from automatic policy stepping bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceFidelityBounds {
    pub renderable: TierRange,
    pub auto_range: TierRange,
}

impl SurfaceFidelityBounds {
    /// Constructs a new renderable and auto-stepping fidelity bounds pair.
    #[must_use]
    pub const fn new(renderable: TierRange, auto_range: TierRange) -> Self {
        Self {
            renderable,
            auto_range,
        }
    }
}

/// Immutable rendering capabilities implied by a [`FidelityProfile`] tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TierCapabilities {
    pub has_vector: bool,
    pub has_elevation_motion: bool,
    pub has_p3_material: bool,
    pub has_native_vibrancy: bool,
    pub has_optical_shaders: bool,
    pub has_hdr_specular: bool,
}

/// Resolves the canonical [`TierCapabilities`] for `profile`.
#[must_use]
pub const fn tier_capabilities(profile: FidelityProfile) -> TierCapabilities {
    match profile {
        FidelityProfile::Plain | FidelityProfile::Solid => TierCapabilities {
            has_vector: false,
            has_elevation_motion: false,
            has_p3_material: false,
            has_native_vibrancy: false,
            has_optical_shaders: false,
            has_hdr_specular: false,
        },
        FidelityProfile::Flat => TierCapabilities {
            has_vector: true,
            has_elevation_motion: false,
            has_p3_material: false,
            has_native_vibrancy: false,
            has_optical_shaders: false,
            has_hdr_specular: false,
        },
        FidelityProfile::Balanced => TierCapabilities {
            has_vector: true,
            has_elevation_motion: true,
            has_p3_material: false,
            has_native_vibrancy: false,
            has_optical_shaders: false,
            has_hdr_specular: false,
        },
        FidelityProfile::Layered => TierCapabilities {
            has_vector: true,
            has_elevation_motion: true,
            has_p3_material: true,
            has_native_vibrancy: true,
            has_optical_shaders: false,
            has_hdr_specular: false,
        },
        FidelityProfile::Optical => TierCapabilities {
            has_vector: true,
            has_elevation_motion: true,
            has_p3_material: true,
            has_native_vibrancy: true,
            has_optical_shaders: true,
            has_hdr_specular: true,
        },
    }
}

/// Minimum APCA contrast (`Lc`) required before enabling quarter-res modal blur.
pub const MIN_MODAL_BLUR_APCA_LC: u8 = 75;

/// Closed audited shader pass catalog (`None` in Phase A `v0.1.0`; Phase B adds modal blur).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShaderPassId {
    #[default]
    None,
    DualKawaseModalBlurQuarterRes,
}

/// Optional display tearing mode for fullscreen high-refresh VRR presentation (Phase B).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VrrTearingMode {
    #[default]
    Disabled,
    DxgiAllowTearing,
    WaylandTearingControlV1,
}

/// Resolves whether tearing VRR presentation is permitted for the current surface state.
pub const fn resolve_vrr_tearing_mode(
    requested: VrrTearingMode,
    refresh_mhz: u32,
    fullscreen: bool,
    zone0_active: bool,
) -> VrrTearingMode {
    if fullscreen && !zone0_active && refresh_mhz >= 120_000 {
        requested
    } else {
        VrrTearingMode::Disabled
    }
}

/// One-strike circuit breaker disabling Phase-B shaders after the first driver fault.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaderFaultBreaker {
    tripped: bool,
    faulted_pass: Option<ShaderPassId>,
    tripped_at_ms: Option<u64>,
    fault_count: u32,
}

impl ShaderFaultBreaker {
    /// Creates an armed breaker with zero recorded faults.
    pub const fn new() -> Self {
        Self {
            tripped: false,
            faulted_pass: None,
            tripped_at_ms: None,
            fault_count: 0,
        }
    }

    /// Returns `true` when the breaker has tripped.
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }

    /// Returns the pass that tripped the breaker, if any.
    pub const fn faulted_pass(&self) -> Option<ShaderPassId> {
        self.faulted_pass
    }

    /// Returns the total number of recorded shader faults.
    pub const fn fault_count(&self) -> u32 {
        self.fault_count
    }

    /// Records a shader fault and immediately trips the one-strike breaker.
    pub fn record_fault(&mut self, pass: ShaderPassId, now_ms: u64) {
        self.fault_count = self.fault_count.saturating_add(1);
        if !self.tripped {
            self.tripped = true;
            self.faulted_pass = Some(pass);
            self.tripped_at_ms = Some(now_ms);
        }
    }

    /// Returns `true` when `pass` is permitted to execute.
    pub const fn allows(&self, pass: ShaderPassId) -> bool {
        match pass {
            ShaderPassId::None => true,
            ShaderPassId::DualKawaseModalBlurQuarterRes => !self.tripped,
        }
    }

    /// Resets the breaker after explicit user recovery or adapter recreation.
    pub fn reset(&mut self) {
        self.tripped = false;
        self.faulted_pass = None;
        self.tripped_at_ms = None;
    }
}

/// Reclaimable GPU offscreen render-target byte budget tracked for `UiEffectsYield`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffscreenTargetBudget {
    allocated_bytes: u64,
    peak_bytes: u64,
    reclaim_count: u32,
}

impl OffscreenTargetBudget {
    /// Creates an empty offscreen render-target budget tracker.
    pub const fn new() -> Self {
        Self {
            allocated_bytes: 0,
            peak_bytes: 0,
            reclaim_count: 0,
        }
    }

    /// Records `bytes` allocated for reclaimable effect targets.
    pub fn allocate(&mut self, bytes: u64) {
        self.allocated_bytes = self.allocated_bytes.saturating_add(bytes);
        if self.allocated_bytes > self.peak_bytes {
            self.peak_bytes = self.allocated_bytes;
        }
    }

    /// Returns currently allocated reclaimable bytes.
    pub const fn allocated_bytes(&self) -> u64 {
        self.allocated_bytes
    }

    /// Returns peak allocated bytes observed.
    pub const fn peak_bytes(&self) -> u64 {
        self.peak_bytes
    }

    /// Returns how many times targets were reclaimed.
    pub const fn reclaim_count(&self) -> u32 {
        self.reclaim_count
    }

    /// Reclaims all offscreen effect targets and returns the bytes freed.
    pub fn reclaim_all(&mut self) -> u64 {
        let freed = self.allocated_bytes;
        self.allocated_bytes = 0;
        if freed > 0 {
            self.reclaim_count = self.reclaim_count.saturating_add(1);
        }
        freed
    }

    /// Automatically purges transient effect targets when entering `Dormant0Hz`.
    pub fn on_dormant_0hz(&mut self) -> u64 {
        self.reclaim_all()
    }
}

/// Evaluates whether Phase-B quarter-res Dual Kawase modal blur may execute.
pub const fn evaluate_phase_b_shader_pass(
    intent: &EffectIntent,
    phase_b_enabled: bool,
    backdrop_apca_lc: u8,
    breaker: &ShaderFaultBreaker,
) -> ShaderPassId {
    if phase_b_enabled
        && matches!(intent.profile, FidelityProfile::Optical)
        && intent.effect_mix_bps == EFFECT_MIX_FULL_BPS
        && backdrop_apca_lc >= MIN_MODAL_BLUR_APCA_LC
        && breaker.allows(ShaderPassId::DualKawaseModalBlurQuarterRes)
    {
        ShaderPassId::DualKawaseModalBlurQuarterRes
    } else {
        ShaderPassId::None
    }
}

/// Reason a fidelity profile was capped below `TierRange::max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClampReason {
    MemoryCritical,
    VramPressure,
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
    PeerCapabilityLackOptical,
    UserPin,
}

impl ClampReason {
    /// Returns the canonical lowercase string identifier for this clamp reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryCritical => "memory_critical",
            Self::VramPressure => "vram_pressure",
            Self::ThermalSerious => "thermal_serious",
            Self::BatterySaver => "battery_saver",
            Self::LlmYield => "llm_yield",
            Self::FrameDeadlineMiss => "frame_deadline_miss",
            Self::SoftwareRasterizer => "software_rasterizer",
            Self::RemoteSession => "remote_session",
            Self::ReducedMotion => "reduced_motion",
            Self::ReducedTransparency => "reduced_transparency",
            Self::HighContrast => "high_contrast",
            Self::TrueBlackOled => "true_black_oled",
            Self::UnverifiedCompositor => "unverified_compositor",
            Self::OrgMdmCap => "org_mdm_cap",
            Self::PeerCapabilityLackOptical => "peer_capability_lack_optical",
            Self::UserPin => "user_pin",
        }
    }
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

/// Encodes [`ProbeHealth::Live`] flags as a compact bitmask for `.srxcap` diagnostics.
///
/// Bit layout: `0 = display`, `1 = gpu`, `2 = memory`, `3 = power`, `4 = thermal`,
/// `5 = remote`, `6 = accessibility`.
#[must_use]
pub const fn probe_health_mask(health: &ProbeHealthMap) -> u8 {
    let mut mask = 0u8;
    if matches!(health.display, ProbeHealth::Live) {
        mask |= 1 << 0;
    }
    if matches!(health.gpu, ProbeHealth::Live) {
        mask |= 1 << 1;
    }
    if matches!(health.memory, ProbeHealth::Live) {
        mask |= 1 << 2;
    }
    if matches!(health.power, ProbeHealth::Live) {
        mask |= 1 << 3;
    }
    if matches!(health.thermal, ProbeHealth::Live) {
        mask |= 1 << 4;
    }
    if matches!(health.remote, ProbeHealth::Live) {
        mask |= 1 << 5;
    }
    if matches!(health.accessibility, ProbeHealth::Live) {
        mask |= 1 << 6;
    }
    mask
}

/// Deduplicated active-clamp snapshot exported as `[morph_clamp]` in `.srxcap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MorphClampDiagnostic {
    pub active_profile: FidelityProfile,
    pub requested_ceiling: Option<FidelityProfile>,
    pub clamp_reason: Option<ClampReason>,
    pub probe_health_mask: u8,
    pub timestamp_ms: u64,
}

/// Generic pressure event consumed by [`MorphPolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPressureEvent {
    pub seq: u64,
    pub psi_some_avg10_bps: u16,
    pub available_bytes: u64,
    pub llm_active: bool,
    #[serde(default)]
    pub vram_budget_bytes: Option<u64>,
    #[serde(default)]
    pub vram_usage_bytes: Option<u64>,
}

/// Three-level VRAM pressure classification shared across `pn-core`, `pn-ffi`, and Wave 3 `.sn`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum VramPressureLevel {
    #[default]
    None = 0,
    Elevated = 1,
    Critical = 2,
}

impl VramPressureLevel {
    /// Returns the ABI integer encoding (`0 = None`, `1 = Elevated`, `2 = Critical`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes an ABI integer fail-closed (`0 => None`, `1 => Elevated`, `_ => Critical`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::None,
            1 => Self::Elevated,
            _ => Self::Critical,
        }
    }
}

/// Classifies VRAM headroom using exact `CRITICAL_VRAM_*` and `ELEVATED_VRAM_*` thresholds.
///
/// Missing budget (`None` or `0`) or missing usage (`None`) returns [`VramPressureLevel::None`].
#[must_use]
pub const fn classify_vram_pressure(
    budget_bytes: Option<u64>,
    usage_bytes: Option<u64>,
) -> VramPressureLevel {
    let budget = match budget_bytes {
        Some(b) if b > 0 => b,
        _ => return VramPressureLevel::None,
    };
    let usage = match usage_bytes {
        Some(u) => u,
        None => return VramPressureLevel::None,
    };
    let free = budget.saturating_sub(usage);
    let clamped_usage = if usage < budget { usage } else { budget };
    let used_bps = ((clamped_usage as u128 * 10_000) / (budget as u128)) as u16;
    if free < CRITICAL_VRAM_FREE_BYTES || used_bps >= CRITICAL_VRAM_USAGE_BPS {
        VramPressureLevel::Critical
    } else if free < ELEVATED_VRAM_FREE_BYTES || used_bps >= ELEVATED_VRAM_USAGE_BPS {
        VramPressureLevel::Elevated
    } else {
        VramPressureLevel::None
    }
}

fn vram_pressure_cap(
    budget_bytes: Option<u64>,
    usage_bytes: Option<u64>,
) -> Option<(FidelityProfile, bool)> {
    match classify_vram_pressure(budget_bytes, usage_bytes) {
        VramPressureLevel::Critical => Some((FidelityProfile::Flat, true)),
        VramPressureLevel::Elevated => Some((FidelityProfile::Balanced, false)),
        VramPressureLevel::None => None,
    }
}

/// Applies additive VRAM headroom clamping onto an evaluated [`FidelityControlState`].
#[must_use]
pub const fn apply_vram_pressure_to_control_state(
    mut state: FidelityControlState,
    budget_bytes: Option<u64>,
    usage_bytes: Option<u64>,
) -> FidelityControlState {
    match classify_vram_pressure(budget_bytes, usage_bytes) {
        VramPressureLevel::None => state,
        VramPressureLevel::Elevated => {
            state.clamp_mask = FidelityClampMask::from_bits(
                state.clamp_mask.bits() | FidelityClampMask::VRAM_PRESSURE.bits(),
            );
            if (FidelityProfile::Balanced as u8) < (state.effective as u8) {
                state.effective = FidelityProfile::Balanced;
            }
            state
        }
        VramPressureLevel::Critical => {
            state.clamp_mask = FidelityClampMask::from_bits(
                state.clamp_mask.bits() | FidelityClampMask::VRAM_PRESSURE.bits(),
            );
            if (FidelityProfile::Flat as u8) < (state.effective as u8) {
                state.effective = FidelityProfile::Flat;
            }
            state.backdrop = EffectiveBackdropPresentation::OpaqueOccluded;
            state
        }
    }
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
    pub display_color_space: DisplayColorSpace,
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
            display_color_space: DisplayColorSpace::Srgb,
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
    /// Returns the minimal `F2 Flat` default slider state (`auto = false`, `level_pct = 40`).
    #[must_use]
    pub const fn minimal_flat_default() -> Self {
        Self {
            auto: false,
            level_pct: FidelityProfile::Flat.default_level_pct(),
            preferred_profile: Some(FidelityProfile::Flat),
            active_profile: FidelityProfile::Flat,
            clamped_ceiling: None,
            clamp_reason: None,
        }
    }

    /// Resolves the user soft ceiling from `preferred_profile` or exact 6-tier `level_pct` bands.
    pub const fn user_ceiling(&self) -> Option<FidelityProfile> {
        if self.auto {
            return None;
        }
        if let Some(p) = self.preferred_profile {
            return Some(p);
        }
        if self.level_pct < 10 {
            Some(FidelityProfile::Plain)
        } else if self.level_pct < 30 {
            Some(FidelityProfile::Solid)
        } else if self.level_pct < 50 {
            Some(FidelityProfile::Flat)
        } else if self.level_pct < 70 {
            Some(FidelityProfile::Balanced)
        } else if self.level_pct < 90 {
            Some(FidelityProfile::Layered)
        } else {
            Some(FidelityProfile::Optical)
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
    pub color_space: DisplayColorSpace,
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
    if !tier_capabilities(profile).has_native_vibrancy || !supports_verified_backdrop_blur {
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

/// Diagnostics snapshot summarizing active morph fidelity, clamping, host probes, and drops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MorphDiagnosticsSnapshot {
    pub active_profile: FidelityProfile,
    pub requested_ceiling: Option<FidelityProfile>,
    pub clamped_ceiling: Option<FidelityProfile>,
    pub clamp_reason: Option<ClampReason>,
    pub os_reduced_motion: bool,
    pub os_reduced_transparency: bool,
    pub gpu_kind: GpuAdapterKind,
    pub display_refresh_mhz: u32,
    pub thermal_state: ThermalLevel,
    pub power_source: PowerSource,
    pub frames_missed_deadline: u64,
    pub ui_pressure_dropped_total: u64,
    pub probe_health: ProbeHealthMap,
}

/// Deterministic, allocation-free integer adaptive fidelity state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MorphPolicyEngine {
    tier_range: TierRange,
    current_profile: FidelityProfile,
    histogram: TumblingHistogram,
    sample_count: u32,
    window_start_ms: Option<u64>,
    last_sample_ms: Option<u64>,
    last_budget_us: u64,
    ewma_p95_us: u64,
    miss_started_ms: Option<u64>,
    stable_started_ms: Option<u64>,
    demotion_timestamps_ms: [u64; 4],
    demotion_count: u8,
    backoff_step: u8,
    cooldown_until_ms: u64,
    session_latched: bool,
    last_transition_ms: Option<u64>,
    frames_missed_deadline: u32,
    active_yield: Option<YieldSignal>,
    last_clamped_ceiling: Option<FidelityProfile>,
    last_clamp_reason: Option<ClampReason>,
    pending_transitions: [Option<MorphTransitionRecord>; MAX_MORPH_TRANSITION_RECORDS],
    transition_head: u8,
    transition_len: u8,
}

impl MorphPolicyEngine {
    /// Creates a policy engine starting conservatively inside `tier_range`.
    pub fn new(tier_range: TierRange) -> Self {
        let initial = tier_range.clamp(FidelityProfile::Balanced);
        Self {
            tier_range,
            current_profile: initial,
            histogram: TumblingHistogram::new(),
            sample_count: 0,
            window_start_ms: None,
            last_sample_ms: None,
            last_budget_us: 16_670,
            ewma_p95_us: 0,
            miss_started_ms: None,
            stable_started_ms: None,
            demotion_timestamps_ms: [0u64; 4],
            demotion_count: 0,
            backoff_step: 0,
            cooldown_until_ms: 0,
            session_latched: false,
            last_transition_ms: None,
            frames_missed_deadline: 0,
            active_yield: None,
            last_clamped_ceiling: None,
            last_clamp_reason: None,
            pending_transitions: [None; MAX_MORPH_TRANSITION_RECORDS],
            transition_head: 0,
            transition_len: 0,
        }
    }

    /// Returns the most recent clamped ceiling produced by `evaluate`.
    pub const fn last_clamped_ceiling(&self) -> Option<FidelityProfile> {
        self.last_clamped_ceiling
    }

    /// Returns the most recent clamp reason produced by `evaluate`.
    pub const fn last_clamp_reason(&self) -> Option<ClampReason> {
        self.last_clamp_reason
    }

    /// Builds a `no_std`-compatible diagnostics snapshot for Inspector and telemetry consumers.
    pub fn diagnostics_snapshot(
        &self,
        snapshot: &HostCapabilitySnapshot,
        slider: &MorphSliderState,
        ui_pressure_dropped_total: u64,
    ) -> MorphDiagnosticsSnapshot {
        MorphDiagnosticsSnapshot {
            active_profile: self.current_profile,
            requested_ceiling: slider.user_ceiling(),
            clamped_ceiling: self.last_clamped_ceiling,
            clamp_reason: self.last_clamp_reason,
            os_reduced_motion: snapshot.os_reduced_motion,
            os_reduced_transparency: snapshot.os_reduced_transparency,
            gpu_kind: snapshot.gpu_kind,
            display_refresh_mhz: snapshot.display_refresh_mhz,
            thermal_state: snapshot.thermal_state,
            power_source: snapshot.power_source,
            frames_missed_deadline: u64::from(self.frames_missed_deadline),
            ui_pressure_dropped_total,
            probe_health: snapshot.health,
        }
    }

    /// Latches a Phase-B cooperative [`YieldSignal`] ceiling.
    pub fn apply_yield_signal(&mut self, signal: YieldSignal) {
        self.active_yield = Some(signal);
    }

    /// Clears any latched Phase-B [`YieldSignal`].
    pub fn clear_yield_signal(&mut self) {
        self.active_yield = None;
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

    /// Returns the number of buffered transition records (`0..=10`).
    #[must_use]
    pub const fn transition_count(&self) -> usize {
        self.transition_len as usize
    }

    /// Returns the buffered transition record at chronological index `idx` without allocating.
    #[must_use]
    pub fn transition_at(&self, idx: usize) -> Option<&MorphTransitionRecord> {
        if idx >= usize::from(self.transition_len) {
            return None;
        }
        let slot = (usize::from(self.transition_head) + idx) % MAX_MORPH_TRANSITION_RECORDS;
        self.pending_transitions[slot].as_ref()
    }

    /// Resets session latch and backoff (e.g., on display/power topology change or slider edit).
    pub fn reset_backoff(&mut self) {
        self.session_latched = false;
        self.backoff_step = 0;
        self.cooldown_until_ms = 0;
        self.demotion_timestamps_ms = [0u64; 4];
        self.demotion_count = 0;
        self.miss_started_ms = None;
        self.stable_started_ms = None;
        self.frames_missed_deadline = 0;
        self.active_yield = None;
    }

    /// Drains newly recorded [`MorphTransitionRecord`] entries for `SrxCapRing`.
    pub fn drain_transitions(&mut self) -> Vec<MorphTransitionRecord> {
        let mut out = Vec::with_capacity(usize::from(self.transition_len));
        for idx in 0..usize::from(self.transition_len) {
            let slot = (usize::from(self.transition_head) + idx) % MAX_MORPH_TRANSITION_RECORDS;
            if let Some(rec) = self.pending_transitions[slot].take() {
                out.push(rec);
            }
        }
        self.transition_head = 0;
        self.transition_len = 0;
        out
    }

    /// Records one active rendered frame duration in microseconds (ignore idle gaps).
    pub fn record_frame_time_us(&mut self, frame_us: u64, now_ms: u64) {
        self.record_frame_time_with_budget_us(frame_us, self.last_budget_us, now_ms);
    }

    /// Records one frame duration in microseconds against an explicit `budget_us` (`O(1)`, zero-alloc).
    pub fn record_frame_time_with_budget_us(&mut self, frame_us: u64, budget_us: u64, now_ms: u64) {
        let safe_budget = budget_us.max(1);
        self.last_budget_us = safe_budget;
        if let Some(prev) = self.last_sample_ms
            && now_ms < prev
        {
            self.histogram.clear();
            self.window_start_ms = Some(now_ms);
            self.last_sample_ms = Some(now_ms);
            self.sample_count = 0;
            return;
        }
        let win_start = *self.window_start_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(win_start) >= WINDOW_MS {
            self.histogram.clear();
            self.window_start_ms = Some(now_ms);
        }
        self.last_sample_ms = Some(now_ms);
        self.histogram.record(frame_us, safe_budget);
        self.sample_count = self.sample_count.saturating_add(1);
        let p95 = u128::from(self.histogram.p95_upper_us(safe_budget).unwrap_or(0));
        let w = u128::from(EWMA_WEIGHT_BPS);
        let next = if self.ewma_p95_us == 0 {
            p95
        } else {
            let num = w
                .saturating_mul(p95)
                .saturating_add((10_000u128 - w).saturating_mul(u128::from(self.ewma_p95_us)));
            num / 10_000u128
        };
        self.ewma_p95_us = u64::try_from(next).unwrap_or(u64::MAX);
    }

    const fn cooldown_for_step(step: u8) -> (u64, bool) {
        match step {
            0 => (BASE_COOLDOWN_MS, false),
            1 => (120_000, false),
            2 => (600_000, false),
            _ => (u64::MAX, true),
        }
    }

    fn record_demotion_timestamp(&mut self, now_ms: u64) -> usize {
        let cutoff = now_ms.saturating_sub(BACKOFF_WINDOW_MS);
        let mut kept = [0u64; 4];
        let mut kept_len = 0usize;
        for &ts in self
            .demotion_timestamps_ms
            .iter()
            .take(usize::from(self.demotion_count))
        {
            if ts >= cutoff && kept_len < kept.len() {
                kept[kept_len] = ts;
                kept_len += 1;
            }
        }
        if kept_len < kept.len() {
            kept[kept_len] = now_ms;
            kept_len += 1;
        } else {
            kept.copy_within(1.., 0);
            kept[3] = now_ms;
        }
        self.demotion_timestamps_ms = kept;
        self.demotion_count = kept_len as u8;
        kept_len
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
            p99_frame_us: self
                .histogram
                .p95_upper_us(self.last_budget_us)
                .unwrap_or(self.ewma_p95_us),
            frames_missed_deadline: self.frames_missed_deadline,
            timestamp_ms: now_ms,
        };
        if usize::from(self.transition_len) < MAX_MORPH_TRANSITION_RECORDS {
            let slot = (usize::from(self.transition_head) + usize::from(self.transition_len))
                % MAX_MORPH_TRANSITION_RECORDS;
            self.pending_transitions[slot] = Some(rec);
            self.transition_len = self.transition_len.saturating_add(1);
        } else {
            let slot = usize::from(self.transition_head);
            self.pending_transitions[slot] = Some(rec);
            self.transition_head = ((slot + 1) % MAX_MORPH_TRANSITION_RECORDS) as u8;
        }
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
        self.evaluate_inner(snapshot, slider, pressure, now_ms, false)
    }

    /// Applies an explicit user slider selection immediately while enforcing every safety ceiling.
    ///
    /// Bypasses active-frame step-up hysteresis (`STABILITY_STEP_UP_MS`), rate limiting, and
    /// backoff latching so manual tier picks respond under `Dormant0Hz`.
    pub fn apply_manual_slider_step(
        &mut self,
        snapshot: &HostCapabilitySnapshot,
        slider: &MorphSliderState,
        pressure: &[ExternalPressureEvent],
        now_ms: u64,
    ) -> EffectIntent {
        self.evaluate_inner(snapshot, slider, pressure, now_ms, true)
    }

    fn evaluate_inner(
        &mut self,
        snapshot: &HostCapabilitySnapshot,
        slider: &MorphSliderState,
        pressure: &[ExternalPressureEvent],
        now_ms: u64,
        manual_step: bool,
    ) -> EffectIntent {
        let latest_pressure = pressure.iter().max_by_key(|p| p.seq).copied();
        let avail_bytes = latest_pressure
            .map(|p| p.available_bytes)
            .or(snapshot.available_ram_bytes);
        let psi_bps = latest_pressure
            .map(|p| p.psi_some_avg10_bps)
            .unwrap_or(snapshot.psi_some_avg10_bps);
        let llm_active = latest_pressure.is_some_and(|p| p.llm_active);
        let vram_budget = latest_pressure
            .and_then(|p| p.vram_budget_bytes)
            .or(snapshot.vram_budget_bytes);
        let vram_usage = latest_pressure
            .and_then(|p| p.vram_usage_bytes)
            .or(snapshot.vram_usage_bytes);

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
            } else if clamped == ceiling && is_imm && !immediate {
                reason = Some(r);
                immediate = true;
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

        if let Some((cap, imm)) = vram_pressure_cap(vram_budget, vram_usage) {
            apply_cap(cap, ClampReason::VramPressure, imm);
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
        if let Some(yield_sig) = self.active_yield {
            apply_cap(yield_sig.target_ceiling, ClampReason::LlmYield, true);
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
        self.last_budget_us = budget_us;
        let miss_threshold = (9_000 * budget_us) / 10_000;
        let step_up_threshold = (5_500 * budget_us) / 10_000;
        let has_samples = self.sample_count > 0;

        let prev = self.current_profile;
        let mut next = prev;
        let mut next_reason = reason;
        let mut transition_cooldown_ms = 0;

        if manual_step {
            next = ceiling;
            self.stable_started_ms = None;
            self.miss_started_ms = None;
        } else if (ceiling as u8) < (prev as u8) {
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
                    FidelityProfile::Optical => FidelityProfile::Layered,
                    FidelityProfile::Layered => FidelityProfile::Balanced,
                    FidelityProfile::Balanced => FidelityProfile::Flat,
                    other => other,
                };
                next = self.tier_range.clamp(next);
                next_reason = Some(ClampReason::FrameDeadlineMiss);
                self.frames_missed_deadline = self.frames_missed_deadline.saturating_add(1);
                self.miss_started_ms = None;

                if self.record_demotion_timestamp(now_ms) >= 2 {
                    self.backoff_step = self.backoff_step.saturating_add(1);
                    self.demotion_timestamps_ms = [0u64; 4];
                    self.demotion_count = 0;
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
            let power_ok_for_layered = snapshot.power_source == PowerSource::Ac
                || (eligible_target as u8) < (FidelityProfile::Layered as u8);
            let env_ok = !llm_active
                && snapshot.thermal_state == ThermalLevel::Nominal
                && !avail_bytes.is_some_and(|b| b < ELEVATED_AVAILABLE_RAM_BYTES)
                && psi_bps < ELEVATED_PSI_BPS
                && power_ok_for_layered;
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
                        FidelityProfile::Balanced => FidelityProfile::Layered,
                        FidelityProfile::Layered => FidelityProfile::Optical,
                        other => other,
                    };
                    next = self.tier_range.clamp(next.min(eligible_target));
                    self.stable_started_ms = None;
                }
            } else {
                self.stable_started_ms = None;
            }
        }

        self.last_clamped_ceiling = if (ceiling as u8) < (self.tier_range.max as u8) {
            Some(ceiling)
        } else {
            None
        };
        self.last_clamp_reason = next_reason;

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

        let caps = tier_capabilities(self.current_profile);
        let effect_mix_bps = self.current_profile.default_effect_mix_bps();
        let blur_enabled = resolve_backdrop_vibrancy(
            snapshot.backdrop_mode,
            snapshot.display_refresh_mhz,
            snapshot.max_refresh_hz,
            self.current_profile,
            snapshot.supports_verified_backdrop_blur,
        ) && !snapshot.os_reduced_transparency
            && !snapshot.high_contrast
            && !snapshot.true_black_oled;
        let shadow_enabled =
            caps.has_elevation_motion && !snapshot.high_contrast && !snapshot.true_black_oled;
        let motion_horizon_ms = if snapshot.os_reduced_motion || !caps.has_elevation_motion {
            0
        } else {
            match self.current_profile {
                FidelityProfile::Balanced => 150,
                FidelityProfile::Layered => SOFT_FADE_MS.min(MAX_MOTION_HORIZON_MS),
                FidelityProfile::Optical => MAX_MOTION_HORIZON_MS,
                FidelityProfile::Plain | FidelityProfile::Solid | FidelityProfile::Flat => 0,
            }
        };

        EffectIntent {
            profile: self.current_profile,
            effect_mix_bps,
            blur_enabled,
            shadow_enabled,
            motion_horizon_ms,
            shader_pass: ShaderPassId::None,
            color_space: snapshot.display_color_space,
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
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        let intent = engine.evaluate(snapshot, slider, pressure, *now_ms);
        append_vector_yaml(&mut out, name, snapshot, intent);
    }
    out
}

/// Emits the canonical 20-scenario conformance fixture covering `F0`-`F5` constraints.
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
        display_color_space: DisplayColorSpace::DisplayP3,
        max_refresh_hz: None,
        org_mdm_max_fidelity: None,
        health: ProbeHealthMap::all_live(),
    };
    let manual_layered = MorphSliderState {
        auto: false,
        level_pct: FidelityProfile::Layered.default_level_pct(),
        preferred_profile: Some(FidelityProfile::Layered),
        ..MorphSliderState::default()
    };
    let manual_optical = MorphSliderState {
        auto: false,
        level_pct: FidelityProfile::Optical.default_level_pct(),
        preferred_profile: Some(FidelityProfile::Optical),
        ..MorphSliderState::default()
    };
    let auto_slider = MorphSliderState::default();
    let llm_pressure = [ExternalPressureEvent {
        seq: 1,
        psi_some_avg10_bps: 0,
        available_bytes: 24 * 1024 * 1024 * 1024,
        llm_active: true,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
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

    let mut hz240 = base.clone();
    hz240.display_refresh_mhz = 240_000;

    let mut hz240_vibrancy = hz240.clone();
    hz240_vibrancy.backdrop_mode = BackdropMode::Vibrancy;

    let mut hz360 = base.clone();
    hz360.display_refresh_mhz = 360_000;

    let mut hz540 = base.clone();
    hz540.display_refresh_mhz = 540_000;

    let mut hz0 = base.clone();
    hz0.display_refresh_mhz = 0;

    let mut mdm_flat = base.clone();
    mdm_flat.org_mdm_max_fidelity = Some(FidelityProfile::Flat);

    let mut thermal_critical = base.clone();
    thermal_critical.thermal_state = ThermalLevel::Critical;

    let mut reduced_a11y = base.clone();
    reduced_a11y.os_reduced_motion = true;
    reduced_a11y.os_reduced_transparency = true;

    let cases: [(
        &str,
        &HostCapabilitySnapshot,
        &MorphSliderState,
        &[ExternalPressureEvent],
        bool,
    ); 20] = [
        (
            "auto_live_144hz_starts_balanced",
            &base,
            &auto_slider,
            &[],
            false,
        ),
        (
            "manual_144hz_layered_vibrancy",
            &base,
            &manual_layered,
            &[],
            true,
        ),
        (
            "manual_480hz_layered_opaque",
            &hz480,
            &manual_layered,
            &[],
            true,
        ),
        ("sw_raster_flat", &sw, &manual_layered, &[], true),
        (
            "laptop_battery_saver_balanced",
            &battery,
            &manual_layered,
            &[],
            true,
        ),
        (
            "llm_active_yield",
            &base,
            &manual_layered,
            &llm_pressure,
            true,
        ),
        ("high_contrast_flat", &hc, &manual_layered, &[], true),
        (
            "true_black_oled_balanced",
            &oled,
            &manual_layered,
            &[],
            true,
        ),
        (
            "unknown_gpu_probe_fail_closed",
            &unknown_gpu,
            &manual_layered,
            &[],
            true,
        ),
        ("remote_ssh_terminal_flat", &ssh, &manual_layered, &[], true),
        (
            "manual_240hz_layered_opaque",
            &hz240,
            &manual_layered,
            &[],
            true,
        ),
        (
            "manual_240hz_explicit_vibrancy",
            &hz240_vibrancy,
            &manual_layered,
            &[],
            true,
        ),
        (
            "manual_360hz_layered_opaque",
            &hz360,
            &manual_layered,
            &[],
            true,
        ),
        (
            "manual_540hz_layered_opaque",
            &hz540,
            &manual_layered,
            &[],
            true,
        ),
        (
            "zero_refresh_fallback_60hz",
            &hz0,
            &manual_layered,
            &[],
            true,
        ),
        (
            "org_mdm_tighten_only_flat",
            &mdm_flat,
            &manual_layered,
            &[],
            true,
        ),
        (
            "thermal_critical_clamp",
            &thermal_critical,
            &manual_layered,
            &[],
            true,
        ),
        (
            "os_reduced_motion_and_transparency",
            &reduced_a11y,
            &manual_layered,
            &[],
            true,
        ),
        (
            "manual_144hz_optical_workstation",
            &base,
            &manual_optical,
            &[],
            true,
        ),
        (
            "manual_480hz_optical_opaque",
            &hz480,
            &manual_optical,
            &[],
            true,
        ),
    ];

    let mut out = String::from("vectors:\n");
    for (name, snapshot, slider, pressure, settle) in cases {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        let intent = if settle {
            let _ = engine.evaluate(snapshot, slider, pressure, 0);
            let _ = engine.evaluate(snapshot, slider, pressure, STABILITY_STEP_UP_MS + 1_000);
            let _ = engine.evaluate(snapshot, slider, pressure, STABILITY_STEP_UP_MS + 2_000);
            engine.evaluate(snapshot, slider, pressure, 2 * STABILITY_STEP_UP_MS + 3_000)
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
            Self::Fixed(profile) => profile.as_str(),
        }
    }

    /// Parses a profile slug (`auto`, `f0`..`f5`, or canonical/legacy tier name), rejecting control/BiDi chars.
    pub fn parse_loose(raw: &str) -> Option<Self> {
        if has_control_or_bidi(raw) {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            Some(Self::Auto)
        } else {
            FidelityProfile::parse_str(trimmed).map(Self::Fixed)
        }
    }
}

/// User-global `[surface]` configuration fields stored in `config.toml` (`INV-SURF-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserSurfaceConfig {
    pub profile: Option<SurfaceProfilePref>,
    pub level_pct: Option<u8>,
    pub backdrop_mode: Option<BackdropMode>,
    pub density: Option<srx_proto::UiDensity>,
    pub chrome_posture: Option<crate::density::ChromePosture>,
    pub tabs_auto_hide: Option<bool>,
    pub status_bar_auto_hide: Option<bool>,
    pub send_on_enter: Option<bool>,
    pub gestures_enabled: Option<bool>,
    pub chrome_opacity_pct: Option<u8>,
}

/// Default Zone 2 chrome opacity percentage on translucent-capable desktop platforms.
pub const DEFAULT_CHROME_OPACITY_PCT: u8 = 80;

/// Clamps an integer chrome opacity percentage to the valid `0..=100` range.
#[must_use]
pub const fn clamp_chrome_opacity_pct(pct: u8) -> u8 {
    if pct > 100 { 100 } else { pct }
}

fn parse_bool_strict(raw: &str) -> Option<bool> {
    if has_control_or_bidi(raw) {
        return None;
    }
    match raw.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(srx_proto::is_invisible_or_control)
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

fn strip_toml_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'#' {
            return &raw[..i];
        }
        i += 1;
    }
    raw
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

/// Parses `[surface]` keys (`profile`, `level_pct`, `backdrop_mode`, `density`,
/// `chrome_posture`, `tabs_auto_hide`, `status_bar_auto_hide`, `send_on_enter`,
/// `gestures_enabled`, `chrome_opacity_pct`) from user-global TOML text.
#[must_use]
pub fn read_user_global_surface_config_from_text(toml_text: &str) -> UserSurfaceConfig {
    let mut cfg = UserSurfaceConfig::default();
    let mut in_surface = false;
    for raw in toml_text.lines() {
        let line = strip_toml_inline_comment(raw).trim();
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
            "density" => {
                if let Some(density) = srx_proto::UiDensity::parse_str(val) {
                    cfg.density = Some(density);
                }
            }
            "chrome_posture" => {
                if let Some(posture) = crate::density::ChromePosture::parse_str(val) {
                    cfg.chrome_posture = Some(posture);
                }
            }
            "tabs_auto_hide" => {
                if let Some(b) = parse_bool_strict(val) {
                    cfg.tabs_auto_hide = Some(b);
                }
            }
            "status_bar_auto_hide" => {
                if let Some(b) = parse_bool_strict(val) {
                    cfg.status_bar_auto_hide = Some(b);
                }
            }
            "send_on_enter" => {
                if let Some(b) = parse_bool_strict(val) {
                    cfg.send_on_enter = Some(b);
                }
            }
            "gestures_enabled" => {
                if let Some(b) = parse_bool_strict(val) {
                    cfg.gestures_enabled = Some(b);
                }
            }
            "chrome_opacity_pct" => {
                if let Ok(pct) = val.trim().parse::<u8>()
                    && pct <= 100
                {
                    cfg.chrome_opacity_pct = Some(pct);
                }
            }
            _ => {}
        }
    }
    cfg
}

#[cfg(not(target_arch = "wasm32"))]
fn set_toml_value_preserving_decor(table: &mut toml_edit::Table, key: &str, val: toml_edit::Value) {
    if let Some(existing_item) = table.get_mut(key)
        && let Some(existing_val) = existing_item.as_value_mut()
    {
        let decor = existing_val.decor().clone();
        let mut next = val;
        *next.decor_mut() = decor;
        *existing_val = next;
    } else {
        table.insert(key, toml_edit::Item::Value(val));
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn update_surface_config_toml_edit(existing: &str, cfg: UserSurfaceConfig) -> Option<String> {
    let mut doc = existing.parse::<toml_edit::DocumentMut>().ok()?;
    if !doc.contains_key("surface") {
        doc.insert("surface", toml_edit::Item::Table(toml_edit::Table::new()));
    }
    let table = doc.get_mut("surface")?.as_table_mut()?;
    if let Some(profile) = cfg.profile {
        set_toml_value_preserving_decor(table, "profile", toml_edit::Value::from(profile.as_str()));
    }
    if let Some(pct) = cfg.level_pct {
        set_toml_value_preserving_decor(
            table,
            "level_pct",
            toml_edit::Value::from(i64::from(pct.min(100))),
        );
    }
    if let Some(mode) = cfg.backdrop_mode {
        set_toml_value_preserving_decor(
            table,
            "backdrop_mode",
            toml_edit::Value::from(mode.as_str()),
        );
    }
    if let Some(density) = cfg.density {
        set_toml_value_preserving_decor(table, "density", toml_edit::Value::from(density.as_str()));
    }
    if let Some(posture) = cfg.chrome_posture {
        set_toml_value_preserving_decor(
            table,
            "chrome_posture",
            toml_edit::Value::from(posture.as_str()),
        );
    }
    if let Some(v) = cfg.tabs_auto_hide {
        set_toml_value_preserving_decor(table, "tabs_auto_hide", toml_edit::Value::from(v));
    }
    if let Some(v) = cfg.status_bar_auto_hide {
        set_toml_value_preserving_decor(table, "status_bar_auto_hide", toml_edit::Value::from(v));
    }
    if let Some(v) = cfg.send_on_enter {
        set_toml_value_preserving_decor(table, "send_on_enter", toml_edit::Value::from(v));
    }
    if let Some(v) = cfg.gestures_enabled {
        set_toml_value_preserving_decor(table, "gestures_enabled", toml_edit::Value::from(v));
    }
    if let Some(pct) = cfg.chrome_opacity_pct {
        set_toml_value_preserving_decor(
            table,
            "chrome_opacity_pct",
            toml_edit::Value::from(i64::from(clamp_chrome_opacity_pct(pct))),
        );
    }
    let mut out = doc.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

/// Updates `[surface]` keys in TOML text while preserving comments, indentation, and other sections.
#[must_use]
pub fn update_surface_config_toml(existing: &str, cfg: UserSurfaceConfig) -> String {
    if cfg.profile.is_none()
        && cfg.level_pct.is_none()
        && cfg.backdrop_mode.is_none()
        && cfg.density.is_none()
        && cfg.chrome_posture.is_none()
        && cfg.tabs_auto_hide.is_none()
        && cfg.status_bar_auto_hide.is_none()
        && cfg.send_on_enter.is_none()
        && cfg.gestures_enabled.is_none()
        && cfg.chrome_opacity_pct.is_none()
    {
        return existing.to_owned();
    }

    #[cfg(not(target_arch = "wasm32"))]
    if let Some(rendered) = update_surface_config_toml_edit(existing, cfg) {
        return rendered;
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_surface = false;
    let mut saw_surface = false;
    let mut written = [false; 10];

    let flush_missing = |lines: &mut Vec<String>, w: &mut [bool; 10]| {
        if !w[0]
            && let Some(profile) = cfg.profile
        {
            lines.push(format!("profile = \"{}\"", profile.as_str()));
            w[0] = true;
        }
        if !w[1]
            && let Some(pct) = cfg.level_pct
        {
            lines.push(format!("level_pct = {}", pct.min(100)));
            w[1] = true;
        }
        if !w[2]
            && let Some(mode) = cfg.backdrop_mode
        {
            lines.push(format!("backdrop_mode = \"{}\"", mode.as_str()));
            w[2] = true;
        }
        if !w[3]
            && let Some(density) = cfg.density
        {
            lines.push(format!("density = \"{}\"", density.as_str()));
            w[3] = true;
        }
        if !w[4]
            && let Some(posture) = cfg.chrome_posture
        {
            lines.push(format!("chrome_posture = \"{}\"", posture.as_str()));
            w[4] = true;
        }
        if !w[5]
            && let Some(v) = cfg.tabs_auto_hide
        {
            lines.push(format!("tabs_auto_hide = {v}"));
            w[5] = true;
        }
        if !w[6]
            && let Some(v) = cfg.status_bar_auto_hide
        {
            lines.push(format!("status_bar_auto_hide = {v}"));
            w[6] = true;
        }
        if !w[7]
            && let Some(v) = cfg.send_on_enter
        {
            lines.push(format!("send_on_enter = {v}"));
            w[7] = true;
        }
        if !w[8]
            && let Some(v) = cfg.gestures_enabled
        {
            lines.push(format!("gestures_enabled = {v}"));
            w[8] = true;
        }
        if !w[9]
            && let Some(pct) = cfg.chrome_opacity_pct
        {
            lines.push(format!(
                "chrome_opacity_pct = {}",
                clamp_chrome_opacity_pct(pct)
            ));
            w[9] = true;
        }
    };

    let format_kv = |raw_line: &str, key: &str, rendered_val: &str| -> String {
        let indent_len = raw_line.len().saturating_sub(raw_line.trim_start().len());
        let indent = &raw_line[..indent_len];
        let code_len = strip_toml_inline_comment(raw_line).len();
        let comment = if code_len < raw_line.len() {
            format!(" {}", raw_line[code_len..].trim_end())
        } else {
            String::new()
        };
        format!("{indent}{key} = {rendered_val}{comment}")
    };

    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_surface {
                flush_missing(&mut out_lines, &mut written);
            }
            in_surface = trimmed[1..trimmed.len() - 1].trim() == "surface";
            if in_surface {
                saw_surface = true;
            }
            out_lines.push(raw_line.to_owned());
            continue;
        }
        if in_surface {
            let uncommented = strip_toml_inline_comment(trimmed).trim();
            if let Some((k, _)) = uncommented.split_once('=') {
                match k.trim() {
                    "profile" if cfg.profile.is_some() => {
                        if let Some(profile) = cfg.profile {
                            out_lines.push(format_kv(
                                raw_line,
                                "profile",
                                &format!("\"{}\"", profile.as_str()),
                            ));
                            written[0] = true;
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
                            written[1] = true;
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
                            written[2] = true;
                            continue;
                        }
                    }
                    "density" if cfg.density.is_some() => {
                        if let Some(density) = cfg.density {
                            out_lines.push(format_kv(
                                raw_line,
                                "density",
                                &format!("\"{}\"", density.as_str()),
                            ));
                            written[3] = true;
                            continue;
                        }
                    }
                    "chrome_posture" if cfg.chrome_posture.is_some() => {
                        if let Some(posture) = cfg.chrome_posture {
                            out_lines.push(format_kv(
                                raw_line,
                                "chrome_posture",
                                &format!("\"{}\"", posture.as_str()),
                            ));
                            written[4] = true;
                            continue;
                        }
                    }
                    "tabs_auto_hide" if cfg.tabs_auto_hide.is_some() => {
                        if let Some(v) = cfg.tabs_auto_hide {
                            out_lines.push(format_kv(raw_line, "tabs_auto_hide", &v.to_string()));
                            written[5] = true;
                            continue;
                        }
                    }
                    "status_bar_auto_hide" if cfg.status_bar_auto_hide.is_some() => {
                        if let Some(v) = cfg.status_bar_auto_hide {
                            out_lines.push(format_kv(
                                raw_line,
                                "status_bar_auto_hide",
                                &v.to_string(),
                            ));
                            written[6] = true;
                            continue;
                        }
                    }
                    "send_on_enter" if cfg.send_on_enter.is_some() => {
                        if let Some(v) = cfg.send_on_enter {
                            out_lines.push(format_kv(raw_line, "send_on_enter", &v.to_string()));
                            written[7] = true;
                            continue;
                        }
                    }
                    "gestures_enabled" if cfg.gestures_enabled.is_some() => {
                        if let Some(v) = cfg.gestures_enabled {
                            out_lines.push(format_kv(raw_line, "gestures_enabled", &v.to_string()));
                            written[8] = true;
                            continue;
                        }
                    }
                    "chrome_opacity_pct" if cfg.chrome_opacity_pct.is_some() => {
                        if let Some(pct) = cfg.chrome_opacity_pct {
                            out_lines.push(format_kv(
                                raw_line,
                                "chrome_opacity_pct",
                                &clamp_chrome_opacity_pct(pct).to_string(),
                            ));
                            written[9] = true;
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
        flush_missing(&mut out_lines, &mut written);
    } else if !saw_surface {
        if !out_lines.is_empty() && out_lines.last().is_some_and(|l| !l.is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push("[surface]".to_owned());
        flush_missing(&mut out_lines, &mut written);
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
                srx_sys::ensure_clean_dir(parent, "surface config directory")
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
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let parent_dir = srx_sys::ensure_clean_dir(parent, "surface config directory")
        .map_err(|e| format!("create config dir failed: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "refusing unsafe config path".to_owned())?;
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("refusing to write symlink or non-regular config path".to_owned());
    }
    srx_sys::OsFs::write_atomic_under(
        &srx_sys::NativeFs,
        &parent_dir,
        file_name,
        rendered.as_bytes(),
    )
    .map_err(|e| format!("write config failed: {e}"))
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
            display_color_space: DisplayColorSpace::DisplayP3,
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
            FidelityProfile::Layered,
            true
        ));
        assert!(resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            144_000,
            None,
            FidelityProfile::Optical,
            true
        ));
        assert!(!resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            145_000,
            None,
            FidelityProfile::Layered,
            true
        ));
        assert!(!resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            480_000,
            None,
            FidelityProfile::Optical,
            true
        ));
        assert!(resolve_backdrop_vibrancy(
            BackdropMode::Auto,
            240_000,
            Some(120),
            FidelityProfile::Layered,
            true
        ));
    }

    #[test]
    fn unknown_probe_fails_closed_to_balanced_and_backoff_latches() {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        let mut snap = live_workstation();
        snap.health.gpu = ProbeHealth::Unsupported;
        let slider = MorphSliderState::default();
        let intent = engine.evaluate(&snap, &slider, &[], 1_000);
        assert_eq!(intent.profile, FidelityProfile::Balanced);
        assert_eq!(intent.shader_pass, ShaderPassId::None);
        // Display-P3 remains orthogonal even when clamped to Balanced.
        assert_eq!(intent.color_space, DisplayColorSpace::DisplayP3);

        // Live AC workstation steps up to Layered then Optical across two 5 s stability windows.
        snap.health.gpu = ProbeHealth::Live;
        let _ = engine.evaluate(&snap, &slider, &[], 2_000);
        let up_layered = engine.evaluate(&snap, &slider, &[], 7_500);
        assert_eq!(up_layered.profile, FidelityProfile::Layered);
        let _ = engine.evaluate(&snap, &slider, &[], 8_000);
        let up_optical = engine.evaluate(&snap, &slider, &[], 13_500);
        assert_eq!(up_optical.profile, FidelityProfile::Optical);

        // Repeated sustained misses escalate cooldown to session-latched.
        for cycle in 0..8u64 {
            let t0 = 20_000 + cycle * 1_000;
            engine.record_frame_time_us(12_000, t0);
            engine.record_frame_time_us(12_000, t0 + 300);
            let _ = engine.evaluate(&snap, &slider, &[], t0);
            let _ = engine.evaluate(&snap, &slider, &[], t0 + 300);
            if engine.active_profile() != FidelityProfile::Optical && !engine.is_session_latched() {
                engine.current_profile = FidelityProfile::Optical;
            }
        }
        assert!(engine.is_session_latched());
        assert!(!engine.drain_transitions().is_empty());
    }

    #[test]
    fn minimal_flat_default_pins_flat_profile() {
        let slider = MorphSliderState::minimal_flat_default();
        assert!(!slider.auto);
        assert_eq!(slider.level_pct, 40);
        assert_eq!(slider.preferred_profile, Some(FidelityProfile::Flat));
        assert_eq!(slider.active_profile, FidelityProfile::Flat);
        assert_eq!(slider.user_ceiling(), Some(FidelityProfile::Flat));
    }

    #[test]
    fn golden_vectors_yaml_is_deterministic() {
        let snap = live_workstation();
        let slider = MorphSliderState {
            auto: false,
            level_pct: 60,
            ..MorphSliderState::default()
        };
        let yaml = format_golden_vectors_yaml(&[("desktop_balanced", &snap, &slider, &[], 1_000)]);
        assert!(yaml.contains("name: desktop_balanced"));
        assert!(yaml.contains("profile: balanced"));
        assert!(yaml.contains("effect_mix_bps: 6000"));
        assert!(yaml.contains("motion_horizon_ms: 150"));
    }

    proptest! {
        #[test]
        fn proptest_no_unbounded_oscillation_under_bursty_load(
            frames in prop::collection::vec(500u64..20_000u64, 1..64)
        ) {
            let mut engine = MorphPolicyEngine::new(TierRange::new(
                FidelityProfile::Flat,
                FidelityProfile::Optical,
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("srx-kit-morph-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        let cfg = UserSurfaceConfig {
            profile: Some(SurfaceProfilePref::Fixed(FidelityProfile::Balanced)),
            level_pct: Some(50),
            backdrop_mode: Some(BackdropMode::Opaque),
            density: Some(srx_proto::UiDensity::Compact),
            ..Default::default()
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

    #[test]
    fn surface_density_round_trip_aliases_comments_and_sibling_preservation() {
        let initial = "\
[surface]
profile = \"balanced\" # keep profile comment
level_pct = 65
backdrop_mode = \"vibrancy\"
";
        let with_density = update_surface_config_toml(
            initial,
            UserSurfaceConfig {
                profile: None,
                level_pct: None,
                backdrop_mode: None,
                density: Some(srx_proto::UiDensity::Compact),
                ..Default::default()
            },
        );
        assert!(with_density.contains("profile = \"balanced\" # keep profile comment"));
        assert!(with_density.contains("level_pct = 65"));
        assert!(with_density.contains("backdrop_mode = \"vibrancy\""));
        assert!(with_density.contains("density = \"compact\""));

        let parsed = read_user_global_surface_config_from_text(&with_density);
        assert_eq!(parsed.density, Some(srx_proto::UiDensity::Compact));
        assert_eq!(
            parsed.profile,
            Some(SurfaceProfilePref::Fixed(FidelityProfile::Balanced))
        );
        assert_eq!(parsed.level_pct, Some(65));
        assert_eq!(parsed.backdrop_mode, Some(BackdropMode::Vibrancy));

        // Updating only profile preserves existing density.
        let profile_only = update_surface_config_toml(
            &with_density,
            UserSurfaceConfig {
                profile: Some(SurfaceProfilePref::Fixed(FidelityProfile::Layered)),
                level_pct: None,
                backdrop_mode: None,
                density: None,
                ..Default::default()
            },
        );
        assert!(profile_only.contains("profile = \"layered\" # keep profile comment"));
        assert!(profile_only.contains("density = \"compact\""));

        // Alias "spacious" parses to Comfortable, and quote-aware # stripping keeps quoted #.
        let alias_toml = "[surface]\ndensity = \"spacious\" # legacy alias\n";
        assert_eq!(
            read_user_global_surface_config_from_text(alias_toml).density,
            Some(srx_proto::UiDensity::Comfortable)
        );
        let hash_in_quote = "[surface]\ndensity = \"normal#ignored\"\n";
        assert_eq!(
            read_user_global_surface_config_from_text(hash_in_quote).density,
            None
        );

        // Control and BiDi characters rejected.
        let bidi = "[surface]\ndensity = \"compact\u{202E}\"\n";
        assert_eq!(
            read_user_global_surface_config_from_text(bidi).density,
            None
        );
    }

    #[test]
    fn shader_fault_breaker_trips_on_first_fault() {
        let mut breaker = ShaderFaultBreaker::new();
        assert!(!breaker.is_tripped());
        assert!(breaker.allows(ShaderPassId::DualKawaseModalBlurQuarterRes));
        assert!(breaker.allows(ShaderPassId::None));
        breaker.record_fault(ShaderPassId::DualKawaseModalBlurQuarterRes, 1_234);
        assert!(breaker.is_tripped());
        assert_eq!(breaker.fault_count(), 1);
        assert_eq!(
            breaker.faulted_pass(),
            Some(ShaderPassId::DualKawaseModalBlurQuarterRes)
        );
        assert!(!breaker.allows(ShaderPassId::DualKawaseModalBlurQuarterRes));
        assert!(breaker.allows(ShaderPassId::None));
        breaker.reset();
        assert!(!breaker.is_tripped());
        assert!(breaker.allows(ShaderPassId::DualKawaseModalBlurQuarterRes));
    }

    #[test]
    fn offscreen_target_budget_reclaims_bytes() {
        let mut budget = OffscreenTargetBudget::new();
        assert_eq!(budget.allocated_bytes(), 0);
        budget.allocate(4 * 1024 * 1024);
        budget.allocate(2 * 1024 * 1024);
        assert_eq!(budget.allocated_bytes(), 6 * 1024 * 1024);
        assert_eq!(budget.peak_bytes(), 6 * 1024 * 1024);
        assert_eq!(budget.reclaim_all(), 6 * 1024 * 1024);
        assert_eq!(budget.allocated_bytes(), 0);
        assert_eq!(budget.reclaim_count(), 1);
        assert_eq!(budget.reclaim_all(), 0);
        assert_eq!(budget.reclaim_count(), 1);
        budget.allocate(1024 * 1024);
        assert_eq!(budget.on_dormant_0hz(), 1024 * 1024);
        assert_eq!(budget.allocated_bytes(), 0);
        assert_eq!(budget.reclaim_count(), 2);
    }

    #[test]
    fn phase_b_dual_kawase_enforces_apca_75_and_breaker() {
        let mut breaker = ShaderFaultBreaker::new();
        let optical_intent = EffectIntent {
            profile: FidelityProfile::Optical,
            effect_mix_bps: EFFECT_MIX_FULL_BPS,
            blur_enabled: false,
            shadow_enabled: true,
            motion_horizon_ms: MAX_MOTION_HORIZON_MS,
            shader_pass: ShaderPassId::None,
            color_space: DisplayColorSpace::HdrEdr,
        };
        assert_eq!(
            evaluate_phase_b_shader_pass(&optical_intent, false, 90, &breaker),
            ShaderPassId::None
        );
        assert_eq!(
            evaluate_phase_b_shader_pass(
                &optical_intent,
                true,
                MIN_MODAL_BLUR_APCA_LC - 1,
                &breaker
            ),
            ShaderPassId::None
        );
        assert_eq!(
            evaluate_phase_b_shader_pass(&optical_intent, true, MIN_MODAL_BLUR_APCA_LC, &breaker),
            ShaderPassId::DualKawaseModalBlurQuarterRes
        );
        let mut layered_intent = optical_intent;
        layered_intent.profile = FidelityProfile::Layered;
        layered_intent.effect_mix_bps = 8_000;
        assert_eq!(
            evaluate_phase_b_shader_pass(&layered_intent, true, 90, &breaker),
            ShaderPassId::None
        );
        let mut half_intent = optical_intent;
        half_intent.effect_mix_bps = 5_000;
        assert_eq!(
            evaluate_phase_b_shader_pass(&half_intent, true, 90, &breaker),
            ShaderPassId::None
        );
        breaker.record_fault(ShaderPassId::DualKawaseModalBlurQuarterRes, 500);
        assert_eq!(
            evaluate_phase_b_shader_pass(&optical_intent, true, 90, &breaker),
            ShaderPassId::None
        );
    }

    #[test]
    fn vrr_tearing_mode_requires_fullscreen_high_hz_and_no_zone0() {
        assert_eq!(
            resolve_vrr_tearing_mode(VrrTearingMode::DxgiAllowTearing, 240_000, true, false),
            VrrTearingMode::DxgiAllowTearing
        );
        assert_eq!(
            resolve_vrr_tearing_mode(
                VrrTearingMode::WaylandTearingControlV1,
                144_000,
                true,
                false
            ),
            VrrTearingMode::WaylandTearingControlV1
        );
        assert_eq!(
            resolve_vrr_tearing_mode(VrrTearingMode::DxgiAllowTearing, 60_000, true, false),
            VrrTearingMode::Disabled
        );
        assert_eq!(
            resolve_vrr_tearing_mode(VrrTearingMode::DxgiAllowTearing, 240_000, false, false),
            VrrTearingMode::Disabled
        );
        assert_eq!(
            resolve_vrr_tearing_mode(VrrTearingMode::DxgiAllowTearing, 240_000, true, true),
            VrrTearingMode::Disabled
        );
    }

    #[test]
    fn tumbling_histogram_is_64_bytes_exact_on_budget_and_fail_closed_over_budget() {
        assert_eq!(core::mem::size_of::<TumblingHistogram>(), 64);
        let mut h = TumblingHistogram::new();
        assert_eq!(h.p95_upper_us(8_000), None);
        h.record(8_000, 8_000);
        assert_eq!(h.p95_upper_us(8_000), Some(8_000));
        h.clear();
        h.record(8_001, 8_000);
        assert!(h.p95_upper_us(8_000).is_some_and(|v| v > 8_000));
    }

    #[test]
    fn engine_clock_regression_and_inline_transition_ring_preserve_latest_10() {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        engine.record_frame_time_with_budget_us(4_000, 8_000, 1_000);
        assert_eq!(engine.sample_count, 1);
        engine.record_frame_time_with_budget_us(9_000, 8_000, 500);
        assert_eq!(engine.sample_count, 0);

        let snap = live_workstation();
        for idx in 0..15u64 {
            let from = if idx % 2 == 0 {
                FidelityProfile::Balanced
            } else {
                FidelityProfile::Layered
            };
            let to = if idx % 2 == 0 {
                FidelityProfile::Layered
            } else {
                FidelityProfile::Balanced
            };
            engine.push_transition(from, to, None, 0, &snap, idx * 100);
        }
        assert_eq!(engine.transition_count(), MAX_MORPH_TRANSITION_RECORDS);
        assert_eq!(engine.transition_at(0).map(|r| r.timestamp_ms), Some(500));
        assert_eq!(engine.transition_at(9).map(|r| r.timestamp_ms), Some(1_400));
        let drained = engine.drain_transitions();
        assert_eq!(drained.len(), MAX_MORPH_TRANSITION_RECORDS);
        assert_eq!(drained[0].timestamp_ms, 500);
        assert_eq!(drained[9].timestamp_ms, 1_400);
        assert_eq!(engine.transition_count(), 0);
    }

    #[test]
    fn diagnostics_snapshot_captures_clamp_reason_accessibility_and_drops() {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        let mut snap = live_workstation();
        snap.os_reduced_transparency = true;
        let slider = MorphSliderState {
            auto: true,
            ..MorphSliderState::default()
        };
        let intent = engine.evaluate(&snap, &slider, &[], 1_000);
        assert!(!intent.blur_enabled);
        let diag = engine.diagnostics_snapshot(&snap, &slider, 7);
        assert_eq!(diag.active_profile, intent.profile);
        assert_eq!(diag.clamped_ceiling, Some(FidelityProfile::Balanced));
        assert_eq!(diag.clamp_reason, Some(ClampReason::ReducedTransparency));
        assert!(diag.os_reduced_transparency);
        assert_eq!(diag.ui_pressure_dropped_total, 7);
    }
}

// ===========================================================================
// Allocation-free kernel primitives aligned with Prangri `pn-core::morph`
// (`ADR-0009` + `ADR-0011`, `Tantrh/prangri` commit `c0d0b46`)
// ===========================================================================

/// Number of canonical Trinity themes aligned with `THEME_SCRIM_MIN_BPS`.
pub const THEME_COUNT: usize = 24;

/// Duration of one tumbling frame-time measurement window in milliseconds.
pub const WINDOW_DURATION_MS: u64 = 750;

/// Minimum clean active time required before stepping up one fidelity tier (`5 s`).
pub const STEP_UP_CLEAN_ACTIVE_MS: u64 = 5_000;

/// Minimum clean active frame count required before stepping up one fidelity tier.
pub const STEP_UP_CLEAN_ACTIVE_FRAMES: u32 = 30;

/// Rate limit for non-urgent transitions in milliseconds.
pub const RATE_LIMIT_MS: u64 = 350;

/// Capacity of the inline transition history ring (zero heap allocation).
pub const TRANSITION_RING_CAP: usize = 10;

/// First-level `FRAME_BUDGET` oscillation cooldown (`30 s`).
pub const COOLDOWN_L1_MS: u64 = 30_000;

/// Second-level `FRAME_BUDGET` oscillation cooldown (`120 s`).
pub const COOLDOWN_L2_MS: u64 = 120_000;

/// Third-level `FRAME_BUDGET` oscillation cooldown (`600 s`).
pub const COOLDOWN_L3_MS: u64 = 600_000;

/// Transient `HostPolicyCeiling` preemption cooldown (`5 s`, never latches session).
pub const HOST_POLICY_COOLDOWN_MS: u64 = 5_000;

/// Scrim opacity threshold above which values snap to fully opaque `10_000 bps`.
pub const SCRIM_OPAQUE_SNAP_THRESHOLD_BPS: u16 = 9_200;

/// Static APCA-W3 verified minimum scrim opacity in basis points (`0..=10_000`).
///
/// Order mirrors canonical `Tantrh/prangri` `pn-core::morph::THEME_SCRIM_MIN_BPS`.
pub const THEME_SCRIM_MIN_BPS: [u16; THEME_COUNT] = [
    8_340, 8_600, 8_790, 8_740, 8_850, 8_810, 10_000, 8_490, 8_880, 8_730, 8_750, 8_730, 8_350,
    8_250, 8_710, 8_780, 8_840, 8_860, 8_730, 8_750, 8_350, 8_960, 10_000, 10_000,
];

const fn profile_allows_shadows(p: FidelityProfile) -> bool {
    (p as u8) >= (FidelityProfile::Balanced as u8)
}

const fn profile_allows_motion(p: FidelityProfile) -> bool {
    (p as u8) >= (FidelityProfile::Flat as u8)
}

const fn profile_step_down(p: FidelityProfile) -> FidelityProfile {
    match p {
        FidelityProfile::Plain | FidelityProfile::Solid => FidelityProfile::Plain,
        FidelityProfile::Flat => FidelityProfile::Solid,
        FidelityProfile::Balanced => FidelityProfile::Flat,
        FidelityProfile::Layered => FidelityProfile::Balanced,
        FidelityProfile::Optical => FidelityProfile::Layered,
    }
}

const fn profile_step_up(p: FidelityProfile) -> FidelityProfile {
    match p {
        FidelityProfile::Plain => FidelityProfile::Solid,
        FidelityProfile::Solid => FidelityProfile::Flat,
        FidelityProfile::Flat => FidelityProfile::Balanced,
        FidelityProfile::Balanced => FidelityProfile::Layered,
        FidelityProfile::Layered | FidelityProfile::Optical => FidelityProfile::Optical,
    }
}

/// Display refresh rate encoded in millihertz (`[1_000..=1_000_000]`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefreshRate(u32);

impl RefreshRate {
    /// Minimum supported refresh rate (`1 Hz`).
    pub const MIN_MHZ: u32 = 1_000;
    /// Maximum supported refresh rate (`1,000 Hz`).
    pub const MAX_MHZ: u32 = 1_000_000;
    /// Default refresh rate when host reports `0 mHz` (`60 Hz`).
    pub const DEFAULT_MHZ: u32 = 60_000;
    /// Refresh rate threshold above which `FidelityBackdropMode::Auto` latches `Opaque` (`144 Hz`).
    pub const HIGH_RATE_BACKDROP_THRESHOLD_MHZ: u32 = 144_000;

    /// Constructs a bounded refresh rate in millihertz (`0` maps to `60_000 mHz`).
    #[must_use]
    pub const fn from_millihertz(mhz: u32) -> Self {
        if mhz == 0 {
            Self(Self::DEFAULT_MHZ)
        } else if mhz < Self::MIN_MHZ {
            Self(Self::MIN_MHZ)
        } else if mhz > Self::MAX_MHZ {
            Self(Self::MAX_MHZ)
        } else {
            Self(mhz)
        }
    }

    /// Constructs a bounded refresh rate from whole Hertz (`0` maps to `60 Hz`).
    #[must_use]
    pub const fn from_hz(hz: u32) -> Self {
        Self::from_millihertz(hz.saturating_mul(1_000))
    }

    /// Returns the clamped refresh rate in millihertz.
    #[must_use]
    pub const fn millihertz(self) -> u32 {
        self.0
    }

    /// Computes exact integer frame interval in nanoseconds (`1e12 / millihertz`).
    #[must_use]
    pub const fn interval_ns(self) -> u64 {
        let divisor = if self.0 < Self::MIN_MHZ {
            Self::DEFAULT_MHZ as u64
        } else {
            self.0 as u64
        };
        1_000_000_000_000u64 / divisor
    }

    /// Computes integer frame interval in microseconds (`interval_ns / 1_000`).
    #[must_use]
    pub const fn interval_us(self) -> u64 {
        self.interval_ns() / 1_000
    }

    /// Reports whether this rate exceeds `144 Hz` (direct-to-display opaque threshold).
    #[must_use]
    pub const fn is_high_rate_opaque(self) -> bool {
        self.0 > Self::HIGH_RATE_BACKDROP_THRESHOLD_MHZ
    }
}

impl Default for RefreshRate {
    fn default() -> Self {
        Self(Self::DEFAULT_MHZ)
    }
}

/// Opacity or ratio in basis points (`0..=10_000`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bps(u16);

impl Bps {
    /// Maximum basis-point value (`100.00%`).
    pub const MAX: u16 = 10_000;
    /// Fully opaque basis-point constant.
    pub const OPAQUE: Self = Self(Self::MAX);
    /// Zero basis-point constant.
    pub const ZERO: Self = Self(0);

    /// Constructs a clamped basis-point value in `[0..=10_000]`.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        if raw > Self::MAX {
            Self(Self::MAX)
        } else {
            Self(raw)
        }
    }

    /// Returns the raw basis-point value (`0..=10_000`).
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Reports whether the value represents full opacity (`10_000 bps`).
    #[must_use]
    pub const fn is_opaque(self) -> bool {
        self.0 == Self::MAX
    }
}

/// Returns the static APCA-verified scrim opacity for `theme_index` (`0..24`).
///
/// Out-of-range indices fail closed to [`Bps::OPAQUE`].
#[must_use]
pub const fn theme_scrim_min_bps(theme_index: u8) -> Bps {
    let idx = theme_index as usize;
    if idx >= THEME_COUNT {
        Bps::OPAQUE
    } else {
        let raw = THEME_SCRIM_MIN_BPS[idx];
        if raw >= SCRIM_OPAQUE_SNAP_THRESHOLD_BPS {
            Bps::OPAQUE
        } else {
            Bps::new(raw)
        }
    }
}

/// User-selected fidelity mode for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityMode {
    Auto,
    Pinned(FidelityProfile),
}

/// Bitmask explaining every active ceiling or clamp applied to the effective tier.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FidelityClampMask(pub u16);

impl FidelityClampMask {
    pub const NONE: Self = Self(0);
    pub const SURFACE_CEILING: Self = Self(1 << 0);
    pub const SOFTWARE_BACKEND: Self = Self(1 << 1);
    pub const REMOTE_SESSION: Self = Self(1 << 2);
    pub const PROBE_UNSUPPORTED: Self = Self(1 << 3);
    pub const REDUCED_MOTION: Self = Self(1 << 4);
    pub const REDUCED_TRANSPARENCY: Self = Self(1 << 5);
    pub const HIGH_CONTRAST: Self = Self(1 << 6);
    pub const TRUE_BLACK_OLED: Self = Self(1 << 7);
    pub const BATTERY_POWER: Self = Self(1 << 8);
    pub const LOW_POWER_MODE: Self = Self(1 << 9);
    pub const THERMAL_PRESSURE: Self = Self(1 << 10);
    pub const MEMORY_PRESSURE: Self = Self(1 << 11);
    pub const FRAME_BUDGET: Self = Self(1 << 12);
    pub const HOST_POLICY: Self = Self(1 << 13);
    pub const VRAM_PRESSURE: Self = Self(1 << 14);
    pub const SHADER_BREAKER: Self = Self(1 << 15);

    /// Wraps raw bit flags.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// Returns raw bit flags.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Reports whether zero clamp flags are active.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Reports whether all bits in `flag` are set.
    #[must_use]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Sets `flag` in place.
    pub const fn insert(&mut self, flag: Self) {
        self.0 |= flag.0;
    }

    /// Clears `flag` in place.
    pub const fn remove(&mut self, flag: Self) {
        self.0 &= !flag.0;
    }

    /// Returns the union of two masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Opaque host-supplied ceiling keeping domain-specific rules out of the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostPolicyCeiling {
    pub max_tier: FidelityProfile,
    pub domain_id: u16,
    pub reason_code: u16,
}

/// Requested backdrop presentation mode for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityBackdropMode {
    Auto,
    Opaque,
    ScrimOnly,
    Vibrancy,
}

/// Window-creation latched backdrop capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LatchedBackdropCap {
    Opaque,
    ScrimOnly,
    Vibrancy,
}

/// Effective per-frame backdrop presentation without recreating the OS window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffectiveBackdropPresentation {
    OpaqueOccluded,
    TranslucentWithScrim { scrim_min_bps: Bps },
}

/// Health status for one host telemetry probe in [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityProbeHealth {
    Ok,
    Degraded,
    Unsupported,
    Failed,
}

/// Health status map across all five host capability probe channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FidelityProbeHealthMap {
    pub gpu: FidelityProbeHealth,
    pub display: FidelityProbeHealth,
    pub power: FidelityProbeHealth,
    pub thermal: FidelityProbeHealth,
    pub memory: FidelityProbeHealth,
}

impl FidelityProbeHealthMap {
    /// Returns a map reporting all probes operational.
    #[must_use]
    pub const fn all_ok() -> Self {
        Self {
            gpu: FidelityProbeHealth::Ok,
            display: FidelityProbeHealth::Ok,
            power: FidelityProbeHealth::Ok,
            thermal: FidelityProbeHealth::Ok,
            memory: FidelityProbeHealth::Ok,
        }
    }

    /// Returns the default headless fail-closed probe map.
    #[must_use]
    pub const fn headless_unsupported() -> Self {
        Self {
            gpu: FidelityProbeHealth::Unsupported,
            display: FidelityProbeHealth::Unsupported,
            power: FidelityProbeHealth::Unsupported,
            thermal: FidelityProbeHealth::Unsupported,
            memory: FidelityProbeHealth::Unsupported,
        }
    }

    /// Reports whether any probe is `Unsupported` or `Failed`.
    #[must_use]
    pub const fn any_unsupported_or_failed(self) -> bool {
        matches!(
            self.gpu,
            FidelityProbeHealth::Unsupported | FidelityProbeHealth::Failed
        ) || matches!(
            self.display,
            FidelityProbeHealth::Unsupported | FidelityProbeHealth::Failed
        ) || matches!(
            self.power,
            FidelityProbeHealth::Unsupported | FidelityProbeHealth::Failed
        ) || matches!(
            self.thermal,
            FidelityProbeHealth::Unsupported | FidelityProbeHealth::Failed
        ) || matches!(
            self.memory,
            FidelityProbeHealth::Unsupported | FidelityProbeHealth::Failed
        )
    }
}

/// Host graphics adapter class for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityAdapterKind {
    HardwareDiscrete,
    HardwareIntegrated,
    Software,
    Headless,
}

/// Host power source state for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityPowerSource {
    Ac,
    Battery,
    LowPowerBattery,
    Unknown,
}

/// Host thermal pressure state for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityThermalLevel {
    Nominal,
    Fair,
    Serious,
    Critical,
}

/// Session transport classification for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityRemoteKind {
    Local,
    Rdp,
    Vnc,
    Ssh,
    Headless,
}

/// Kernel shader pass identifiers for Phase-B GPU backends.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FidelityShaderPass {
    None = 0,
    ScrimTint = 1,
    KawaseDown = 2,
    KawaseUp = 3,
    VibrancyComposite = 4,
}

/// Copyable pure-data host snapshot for [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityHostSnapshot {
    pub surface_range: TierRange,
    pub refresh_rate: RefreshRate,
    pub adapter_kind: FidelityAdapterKind,
    pub power_source: FidelityPowerSource,
    pub thermal_level: FidelityThermalLevel,
    pub remote_kind: FidelityRemoteKind,
    pub probe_health: FidelityProbeHealthMap,
    pub backdrop_mode: FidelityBackdropMode,
    pub theme_index: u8,
    pub reduced_motion: bool,
    pub reduced_transparency: bool,
    pub high_contrast: bool,
    pub true_black_oled: bool,
    pub memory_pressure: bool,
    pub software_fallback: bool,
}

impl Default for FidelityHostSnapshot {
    fn default() -> Self {
        Self {
            surface_range: TierRange {
                min: FidelityProfile::Flat,
                max: FidelityProfile::Layered,
            },
            refresh_rate: RefreshRate::default(),
            adapter_kind: FidelityAdapterKind::HardwareDiscrete,
            power_source: FidelityPowerSource::Ac,
            thermal_level: FidelityThermalLevel::Nominal,
            remote_kind: FidelityRemoteKind::Local,
            probe_health: FidelityProbeHealthMap::all_ok(),
            backdrop_mode: FidelityBackdropMode::Auto,
            theme_index: 0,
            reduced_motion: false,
            reduced_transparency: false,
            high_contrast: false,
            true_black_oled: false,
            memory_pressure: false,
            software_fallback: false,
        }
    }
}

/// External host pressure update consumed by [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FidelityPressureEvent {
    pub host_ceiling: Option<HostPolicyCeiling>,
    pub software_fallback: bool,
    pub memory_pressure: bool,
    pub thermal_level: Option<FidelityThermalLevel>,
    pub power_source: Option<FidelityPowerSource>,
    pub pressure_active: bool,
}

/// Externally observable fidelity state snapshot from [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityControlState {
    pub mode: FidelityMode,
    pub requested: FidelityProfile,
    pub effective: FidelityProfile,
    pub clamp_mask: FidelityClampMask,
    pub latched_backdrop: LatchedBackdropCap,
    pub backdrop: EffectiveBackdropPresentation,
    pub oscillation_level: u8,
    pub session_latched: bool,
    pub ewma_p95_us: u64,
}

/// Resolved rendering intent derived from [`FidelityControlState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityEffectIntent {
    pub tier: FidelityProfile,
    pub allow_shadows: bool,
    pub allow_motion: bool,
    pub transition_ms: u16,
    pub backdrop: EffectiveBackdropPresentation,
    pub shader_pass: FidelityShaderPass,
}

/// One inline transition log entry stored inside [`FidelityPolicyKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityTransitionRecord {
    pub from: FidelityProfile,
    pub to: FidelityProfile,
    pub clamp_mask: FidelityClampMask,
    pub timestamp_ms: u64,
    pub urgent_bypass: bool,
}

impl FidelityTransitionRecord {
    const EMPTY: Self = Self {
        from: FidelityProfile::Plain,
        to: FidelityProfile::Plain,
        clamp_mask: FidelityClampMask::NONE,
        timestamp_ms: 0,
        urgent_bypass: false,
    };
}

/// Initial startup verdict latched when [`FidelityPolicyKernel::new`] executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityStartupVerdict {
    pub initial_tier: FidelityProfile,
    pub clamp_mask: FidelityClampMask,
    pub latched_backdrop: LatchedBackdropCap,
    pub timestamp_ms: u64,
}

/// Computes the window-creation latched backdrop capability.
#[must_use]
pub const fn latch_backdrop_cap(
    mode: FidelityBackdropMode,
    refresh_rate: RefreshRate,
    surface_range: TierRange,
) -> LatchedBackdropCap {
    if (surface_range.max as u8) < (FidelityProfile::Balanced as u8) {
        return LatchedBackdropCap::Opaque;
    }
    match mode {
        FidelityBackdropMode::Opaque => LatchedBackdropCap::Opaque,
        FidelityBackdropMode::ScrimOnly => LatchedBackdropCap::ScrimOnly,
        FidelityBackdropMode::Vibrancy => {
            if refresh_rate.is_high_rate_opaque()
                || (surface_range.max as u8) < (FidelityProfile::Layered as u8)
            {
                LatchedBackdropCap::Opaque
            } else {
                LatchedBackdropCap::Vibrancy
            }
        }
        FidelityBackdropMode::Auto => {
            if refresh_rate.is_high_rate_opaque() {
                LatchedBackdropCap::Opaque
            } else if (surface_range.max as u8) >= (FidelityProfile::Layered as u8) {
                LatchedBackdropCap::Vibrancy
            } else {
                LatchedBackdropCap::ScrimOnly
            }
        }
    }
}

fn evaluate_kernel_ceiling(
    snapshot: &FidelityHostSnapshot,
    host_ceiling: Option<HostPolicyCeiling>,
) -> (FidelityProfile, FidelityClampMask) {
    let mut cap = snapshot.surface_range.max;
    let mut mask = FidelityClampMask::NONE;

    if snapshot.software_fallback || snapshot.adapter_kind == FidelityAdapterKind::Software {
        if (FidelityProfile::Solid as u8) < (cap as u8) {
            cap = FidelityProfile::Solid;
        }
        mask.insert(FidelityClampMask::SOFTWARE_BACKEND);
    }

    match snapshot.remote_kind {
        FidelityRemoteKind::Local => {}
        FidelityRemoteKind::Rdp | FidelityRemoteKind::Vnc => {
            if (FidelityProfile::Flat as u8) < (cap as u8) {
                cap = FidelityProfile::Flat;
            }
            mask.insert(FidelityClampMask::REMOTE_SESSION);
        }
        FidelityRemoteKind::Ssh | FidelityRemoteKind::Headless => {
            cap = FidelityProfile::Plain;
            mask.insert(FidelityClampMask::REMOTE_SESSION);
        }
    }

    if snapshot.adapter_kind == FidelityAdapterKind::Headless {
        cap = FidelityProfile::Plain;
        mask.insert(FidelityClampMask::REMOTE_SESSION);
    }

    if snapshot.probe_health.any_unsupported_or_failed() {
        if (FidelityProfile::Balanced as u8) < (cap as u8) {
            cap = FidelityProfile::Balanced;
        }
        mask.insert(FidelityClampMask::PROBE_UNSUPPORTED);
    }

    if snapshot.reduced_motion {
        if (FidelityProfile::Balanced as u8) < (cap as u8) {
            cap = FidelityProfile::Balanced;
        }
        mask.insert(FidelityClampMask::REDUCED_MOTION);
    }

    if snapshot.reduced_transparency {
        if (FidelityProfile::Balanced as u8) < (cap as u8) {
            cap = FidelityProfile::Balanced;
        }
        mask.insert(FidelityClampMask::REDUCED_TRANSPARENCY);
    }

    if snapshot.high_contrast {
        if (FidelityProfile::Flat as u8) < (cap as u8) {
            cap = FidelityProfile::Flat;
        }
        mask.insert(FidelityClampMask::HIGH_CONTRAST);
    }

    if snapshot.true_black_oled {
        if (FidelityProfile::Flat as u8) < (cap as u8) {
            cap = FidelityProfile::Flat;
        }
        mask.insert(FidelityClampMask::TRUE_BLACK_OLED);
    }

    match snapshot.power_source {
        FidelityPowerSource::Ac | FidelityPowerSource::Unknown => {}
        FidelityPowerSource::Battery => {
            if (FidelityProfile::Balanced as u8) < (cap as u8) {
                cap = FidelityProfile::Balanced;
            }
            mask.insert(FidelityClampMask::BATTERY_POWER);
        }
        FidelityPowerSource::LowPowerBattery => {
            if (FidelityProfile::Flat as u8) < (cap as u8) {
                cap = FidelityProfile::Flat;
            }
            mask.insert(FidelityClampMask::LOW_POWER_MODE);
        }
    }

    match snapshot.thermal_level {
        FidelityThermalLevel::Nominal | FidelityThermalLevel::Fair => {}
        FidelityThermalLevel::Serious => {
            if (FidelityProfile::Flat as u8) < (cap as u8) {
                cap = FidelityProfile::Flat;
            }
            mask.insert(FidelityClampMask::THERMAL_PRESSURE);
        }
        FidelityThermalLevel::Critical => {
            if (FidelityProfile::Solid as u8) < (cap as u8) {
                cap = FidelityProfile::Solid;
            }
            mask.insert(FidelityClampMask::THERMAL_PRESSURE);
        }
    }

    if snapshot.memory_pressure {
        if (FidelityProfile::Solid as u8) < (cap as u8) {
            cap = FidelityProfile::Solid;
        }
        mask.insert(FidelityClampMask::MEMORY_PRESSURE);
    }

    if let Some(policy) = host_ceiling {
        if (policy.max_tier as u8) < (cap as u8) {
            cap = policy.max_tier;
        }
        mask.insert(FidelityClampMask::HOST_POLICY);
    }

    let min_floor = snapshot.surface_range.min;
    let effective_cap = if (cap as u8) < (min_floor as u8)
        && !mask.contains(FidelityClampMask::SOFTWARE_BACKEND)
        && !mask.contains(FidelityClampMask::MEMORY_PRESSURE)
        && !mask.contains(FidelityClampMask::REMOTE_SESSION)
        && !mask.contains(FidelityClampMask::THERMAL_PRESSURE)
        && !mask.contains(FidelityClampMask::HOST_POLICY)
    {
        min_floor
    } else {
        cap
    };

    (effective_cap, mask)
}

fn resolve_kernel_backdrop(
    tier: FidelityProfile,
    latched: LatchedBackdropCap,
    snapshot: &FidelityHostSnapshot,
) -> EffectiveBackdropPresentation {
    if (tier as u8) <= (FidelityProfile::Flat as u8)
        || latched == LatchedBackdropCap::Opaque
        || snapshot.software_fallback
        || snapshot.adapter_kind == FidelityAdapterKind::Software
        || snapshot.high_contrast
        || snapshot.true_black_oled
        || snapshot.reduced_transparency
        || snapshot.refresh_rate.is_high_rate_opaque()
    {
        return EffectiveBackdropPresentation::OpaqueOccluded;
    }
    let scrim = theme_scrim_min_bps(snapshot.theme_index);
    if scrim.is_opaque() {
        EffectiveBackdropPresentation::OpaqueOccluded
    } else {
        EffectiveBackdropPresentation::TranslucentWithScrim {
            scrim_min_bps: scrim,
        }
    }
}

const fn is_urgent_mask(mask: FidelityClampMask) -> bool {
    mask.contains(FidelityClampMask::SOFTWARE_BACKEND)
        || mask.contains(FidelityClampMask::MEMORY_PRESSURE)
        || mask.contains(FidelityClampMask::THERMAL_PRESSURE)
        || mask.contains(FidelityClampMask::HIGH_CONTRAST)
        || mask.contains(FidelityClampMask::TRUE_BLACK_OLED)
        || mask.contains(FidelityClampMask::HOST_POLICY)
        || mask.contains(FidelityClampMask::REMOTE_SESSION)
}

const fn kernel_cooldown_for_level(level: u8) -> u64 {
    match level {
        0 => 0,
        1 => COOLDOWN_L1_MS,
        2 => COOLDOWN_L2_MS,
        _ => COOLDOWN_L3_MS,
    }
}

/// Fixed-layout `Copy` adaptive fidelity policy kernel mirroring `pn-core::morph::FidelityPolicyKernel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FidelityPolicyKernel {
    snapshot: FidelityHostSnapshot,
    mode: FidelityMode,
    effective: FidelityProfile,
    budget_tier: FidelityProfile,
    clamp_mask: FidelityClampMask,
    host_ceiling: Option<HostPolicyCeiling>,
    latched_backdrop: LatchedBackdropCap,
    histogram: TumblingHistogram,
    window_start_ms: u64,
    ewma_p95_us: u64,
    ewma_initialized: bool,
    last_timestamp_ms: u64,
    last_transition_ms: u64,
    quiescent_wall_ms: u64,
    clean_active_ms: u64,
    clean_active_frames: u32,
    active_cooldown_ms: u64,
    oscillation_level: u8,
    session_latched: bool,
    transitions: [FidelityTransitionRecord; TRANSITION_RING_CAP],
    transition_head: usize,
    transition_len: usize,
    startup_verdict: FidelityStartupVerdict,
}

impl FidelityPolicyKernel {
    /// Initializes a new policy kernel from a host snapshot and monotonic timestamp.
    #[must_use]
    pub fn new(snapshot: FidelityHostSnapshot, now_ms: u64) -> Self {
        let latched_backdrop = latch_backdrop_cap(
            snapshot.backdrop_mode,
            snapshot.refresh_rate,
            snapshot.surface_range,
        );
        let (cap, mut mask) = evaluate_kernel_ceiling(&snapshot, None);
        let requested = snapshot.surface_range.max;
        let effective = if (requested as u8) > (cap as u8) {
            if mask.is_empty() {
                mask.insert(FidelityClampMask::SURFACE_CEILING);
            }
            cap
        } else {
            requested
        };
        let startup_verdict = FidelityStartupVerdict {
            initial_tier: effective,
            clamp_mask: mask,
            latched_backdrop,
            timestamp_ms: now_ms,
        };
        Self {
            snapshot,
            mode: FidelityMode::Auto,
            effective,
            budget_tier: effective,
            clamp_mask: mask,
            host_ceiling: None,
            latched_backdrop,
            histogram: TumblingHistogram::new(),
            window_start_ms: now_ms,
            ewma_p95_us: 0,
            ewma_initialized: false,
            last_timestamp_ms: now_ms,
            last_transition_ms: now_ms,
            quiescent_wall_ms: 0,
            clean_active_ms: 0,
            clean_active_frames: 0,
            active_cooldown_ms: 0,
            oscillation_level: 0,
            session_latched: false,
            transitions: [FidelityTransitionRecord::EMPTY; TRANSITION_RING_CAP],
            transition_head: 0,
            transition_len: 0,
            startup_verdict,
        }
    }

    fn advance_clock(&mut self, now_ms: u64) -> u64 {
        if now_ms < self.last_timestamp_ms {
            self.last_timestamp_ms = now_ms;
            self.window_start_ms = now_ms;
            self.last_transition_ms = now_ms;
            return 0;
        }
        let dt = now_ms.saturating_sub(self.last_timestamp_ms);
        self.last_timestamp_ms = now_ms;
        self.quiescent_wall_ms = self.quiescent_wall_ms.saturating_add(dt);
        dt
    }

    fn record_transition(
        &mut self,
        from: FidelityProfile,
        to: FidelityProfile,
        mask: FidelityClampMask,
        now_ms: u64,
        urgent_bypass: bool,
    ) {
        let rec = FidelityTransitionRecord {
            from,
            to,
            clamp_mask: mask,
            timestamp_ms: now_ms,
            urgent_bypass,
        };
        let slot = (self.transition_head + self.transition_len) % TRANSITION_RING_CAP;
        if self.transition_len < TRANSITION_RING_CAP {
            self.transitions[slot] = rec;
            self.transition_len += 1;
        } else {
            self.transitions[self.transition_head] = rec;
            self.transition_head = (self.transition_head + 1) % TRANSITION_RING_CAP;
        }
        self.last_transition_ms = now_ms;
    }

    fn recompute(&mut self, now_ms: u64, bypass_rate_limit: bool) -> FidelityControlState {
        let requested = match self.mode {
            FidelityMode::Auto => self.snapshot.surface_range.max,
            FidelityMode::Pinned(tier) => tier,
        };
        let (cap, mut mask) = evaluate_kernel_ceiling(&self.snapshot, self.host_ceiling);
        let mut target = requested;

        if (target as u8) > (cap as u8) {
            if mask.is_empty() {
                mask.insert(FidelityClampMask::SURFACE_CEILING);
            }
            target = cap;
        } else if (target as u8) > (self.snapshot.surface_range.max as u8) {
            mask.insert(FidelityClampMask::SURFACE_CEILING);
            target = self.snapshot.surface_range.max;
        }

        if matches!(self.mode, FidelityMode::Auto) && (self.budget_tier as u8) < (target as u8) {
            target = self.budget_tier;
            mask.insert(FidelityClampMask::FRAME_BUDGET);
        }

        if (target as u8) < (self.snapshot.surface_range.min as u8)
            && !mask.contains(FidelityClampMask::SOFTWARE_BACKEND)
            && !mask.contains(FidelityClampMask::MEMORY_PRESSURE)
            && !mask.contains(FidelityClampMask::REMOTE_SESSION)
            && !mask.contains(FidelityClampMask::THERMAL_PRESSURE)
            && !mask.contains(FidelityClampMask::HOST_POLICY)
        {
            target = self.snapshot.surface_range.min;
        }

        let prev = self.effective;
        let urgent = bypass_rate_limit || ((target as u8) < (prev as u8) && is_urgent_mask(mask));
        let elapsed_since_tx = now_ms.saturating_sub(self.last_transition_ms);

        if target != prev && (urgent || elapsed_since_tx >= RATE_LIMIT_MS) {
            self.effective = target;
            self.record_transition(prev, target, mask, now_ms, urgent);
        }
        self.clamp_mask = mask;
        self.state()
    }

    /// Updates user-requested [`FidelityMode`] (`Auto` or `Pinned(tier)`).
    pub fn set_mode(&mut self, mode: FidelityMode, now_ms: u64) -> FidelityControlState {
        let _ = self.advance_clock(now_ms);
        self.mode = mode;
        if let FidelityMode::Pinned(tier) = mode {
            self.budget_tier = tier;
        }
        self.recompute(now_ms, true)
    }

    /// Replaces the host capability snapshot while preserving `latched_backdrop`.
    pub fn update_snapshot(
        &mut self,
        snapshot: FidelityHostSnapshot,
        now_ms: u64,
    ) -> FidelityControlState {
        let _ = self.advance_clock(now_ms);
        self.snapshot = snapshot;
        self.recompute(now_ms, false)
    }

    /// Applies an external pressure update with `0 ms` downward bypass and zero backoff churn.
    pub fn apply_external_pressure(
        &mut self,
        event: FidelityPressureEvent,
        now_ms: u64,
    ) -> FidelityControlState {
        let _ = self.advance_clock(now_ms);
        let prev_host_ceiling = self.host_ceiling;

        if event.software_fallback {
            self.snapshot.software_fallback = true;
        }
        if event.memory_pressure {
            self.snapshot.memory_pressure = true;
        }
        if let Some(thermal) = event.thermal_level {
            self.snapshot.thermal_level = thermal;
        }
        if let Some(power) = event.power_source {
            self.snapshot.power_source = power;
        }
        if event.pressure_active {
            if let Some(ceiling) = event.host_ceiling {
                self.host_ceiling = Some(ceiling);
                if prev_host_ceiling.is_none() && self.active_cooldown_ms < HOST_POLICY_COOLDOWN_MS
                {
                    self.active_cooldown_ms = HOST_POLICY_COOLDOWN_MS;
                }
                self.quiescent_wall_ms = 0;
                self.clean_active_ms = 0;
                self.clean_active_frames = 0;
            }
        } else if event.host_ceiling.is_some() || prev_host_ceiling.is_some() {
            self.host_ceiling = None;
        }

        self.recompute(now_ms, true)
    }

    /// Records one completed frame duration and evaluates `750 ms` tumbling hysteresis.
    pub fn record_frame(&mut self, frame_us: u64, now_ms: u64) -> FidelityControlState {
        let dt_ms = self.advance_clock(now_ms);
        let budget_us = self.snapshot.refresh_rate.interval_us().max(1);

        self.histogram.record(frame_us, budget_us);
        let active_dt = if dt_ms > WINDOW_DURATION_MS {
            WINDOW_DURATION_MS
        } else {
            dt_ms
        };
        if frame_us <= budget_us {
            self.clean_active_ms = self.clean_active_ms.saturating_add(active_dt);
            self.clean_active_frames = self.clean_active_frames.saturating_add(1);
        } else {
            self.clean_active_ms = 0;
            self.clean_active_frames = 0;
        }

        let window_elapsed = now_ms.saturating_sub(self.window_start_ms);
        if window_elapsed >= WINDOW_DURATION_MS {
            let window_p95 = self.histogram.p95_upper_us(budget_us);
            if let Some(p95) = window_p95 {
                if !self.ewma_initialized {
                    self.ewma_p95_us = p95;
                    self.ewma_initialized = true;
                } else {
                    self.ewma_p95_us =
                        (self.ewma_p95_us.saturating_mul(3).saturating_add(p95) + 2) / 4;
                }
            }
            self.histogram.clear();
            self.window_start_ms = now_ms;

            if matches!(self.mode, FidelityMode::Auto) && self.ewma_initialized {
                let current_over = window_p95.is_some_and(|p95| p95 > budget_us);
                let over_budget = current_over && self.ewma_p95_us > budget_us;
                if over_budget {
                    self.clean_active_ms = 0;
                    self.clean_active_frames = 0;
                    self.quiescent_wall_ms = 0;
                    if (self.budget_tier as u8) > (self.snapshot.surface_range.min as u8) {
                        self.budget_tier = profile_step_down(self.budget_tier);
                    }
                    self.oscillation_level = self.oscillation_level.saturating_add(1);
                    if self.oscillation_level >= 4 {
                        self.session_latched = true;
                        self.active_cooldown_ms = COOLDOWN_L3_MS;
                    } else {
                        self.active_cooldown_ms = kernel_cooldown_for_level(self.oscillation_level);
                    }
                    return self.recompute(now_ms, true);
                } else if !self.session_latched
                    && self.ewma_p95_us <= budget_us
                    && self.quiescent_wall_ms >= self.active_cooldown_ms
                    && self.clean_active_ms >= STEP_UP_CLEAN_ACTIVE_MS
                    && self.clean_active_frames >= STEP_UP_CLEAN_ACTIVE_FRAMES
                    && (self.budget_tier as u8) < (self.snapshot.surface_range.max as u8)
                {
                    self.budget_tier = profile_step_up(self.budget_tier);
                    self.clean_active_ms = 0;
                    self.clean_active_frames = 0;
                    self.quiescent_wall_ms = 0;
                    return self.recompute(now_ms, false);
                }
            }
        }

        self.recompute(now_ms, false)
    }

    /// Returns the current externally observable [`FidelityControlState`].
    #[must_use]
    pub fn state(&self) -> FidelityControlState {
        let requested = match self.mode {
            FidelityMode::Auto => self.snapshot.surface_range.max,
            FidelityMode::Pinned(tier) => tier,
        };
        let backdrop =
            resolve_kernel_backdrop(self.effective, self.latched_backdrop, &self.snapshot);
        FidelityControlState {
            mode: self.mode,
            requested,
            effective: self.effective,
            clamp_mask: self.clamp_mask,
            latched_backdrop: self.latched_backdrop,
            backdrop,
            oscillation_level: self.oscillation_level,
            session_latched: self.session_latched,
            ewma_p95_us: self.ewma_p95_us,
        }
    }

    /// Returns the resolved [`FidelityEffectIntent`] for the active fidelity tier.
    #[must_use]
    pub fn effect_intent(&self) -> FidelityEffectIntent {
        let backdrop =
            resolve_kernel_backdrop(self.effective, self.latched_backdrop, &self.snapshot);
        let allow_shadows = profile_allows_shadows(self.effective)
            && !self.snapshot.high_contrast
            && !self.snapshot.true_black_oled
            && !self.snapshot.software_fallback;
        let allow_motion = profile_allows_motion(self.effective) && !self.snapshot.reduced_motion;
        let transition_ms = if !allow_motion {
            0
        } else if self.effective == FidelityProfile::Optical {
            240
        } else if self.effective == FidelityProfile::Layered {
            180
        } else {
            120
        };
        let shader_pass = match (self.effective, backdrop) {
            (
                FidelityProfile::Optical,
                EffectiveBackdropPresentation::TranslucentWithScrim { .. },
            ) => FidelityShaderPass::KawaseDown,
            (
                FidelityProfile::Layered,
                EffectiveBackdropPresentation::TranslucentWithScrim { .. },
            ) => FidelityShaderPass::VibrancyComposite,
            (
                FidelityProfile::Balanced,
                EffectiveBackdropPresentation::TranslucentWithScrim { .. },
            ) => FidelityShaderPass::ScrimTint,
            _ => FidelityShaderPass::None,
        };
        FidelityEffectIntent {
            tier: self.effective,
            allow_shadows,
            allow_motion,
            transition_ms,
            backdrop,
            shader_pass,
        }
    }

    /// Returns the startup verdict captured at kernel initialization.
    #[must_use]
    pub const fn startup_verdict(&self) -> FidelityStartupVerdict {
        self.startup_verdict
    }

    /// Returns the current EWMA `p95` frame duration in microseconds.
    #[must_use]
    pub const fn ewma_p95_us(&self) -> u64 {
        self.ewma_p95_us
    }

    /// Returns the retained inline transition history in chronological order.
    #[must_use]
    pub fn transitions(&self) -> Vec<FidelityTransitionRecord> {
        let mut out = Vec::with_capacity(self.transition_len);
        for offset in 0..self.transition_len {
            let idx = (self.transition_head + offset) % TRANSITION_RING_CAP;
            out.push(self.transitions[idx]);
        }
        out
    }

    /// Returns the retained transition count (`0..=10`).
    #[must_use]
    pub const fn transition_len(&self) -> usize {
        self.transition_len
    }
}

#[cfg(test)]
mod fidelity_kernel_tests {
    use super::*;

    #[test]
    fn histogram_is_64_byte_pod_and_scrim_table_fails_closed() {
        assert_eq!(core::mem::size_of::<TumblingHistogram>(), 64);
        assert_eq!(theme_scrim_min_bps(0), Bps::new(8_340));
        assert_eq!(theme_scrim_min_bps(1), Bps::new(8_600));
        assert_eq!(theme_scrim_min_bps(6), Bps::OPAQUE);
        assert_eq!(theme_scrim_min_bps(12), Bps::new(8_350));
        assert_eq!(theme_scrim_min_bps(13), Bps::new(8_250));
        assert_eq!(theme_scrim_min_bps(20), Bps::new(8_350));
        assert_eq!(theme_scrim_min_bps(21), Bps::new(8_960));
        assert_eq!(theme_scrim_min_bps(22), Bps::OPAQUE);
        assert_eq!(theme_scrim_min_bps(23), Bps::OPAQUE);
        assert_eq!(theme_scrim_min_bps(24), Bps::OPAQUE);
        assert_eq!(theme_scrim_min_bps(99), Bps::OPAQUE);
    }

    #[test]
    fn classify_and_apply_vram_pressure_thresholds() {
        let gib = 1_024 * 1_024 * 1_024u64;
        assert_eq!(
            classify_vram_pressure(None, Some(100)),
            VramPressureLevel::None
        );
        assert_eq!(
            classify_vram_pressure(Some(0), Some(100)),
            VramPressureLevel::None
        );
        assert_eq!(
            classify_vram_pressure(Some(8 * gib), None),
            VramPressureLevel::None
        );
        assert_eq!(
            classify_vram_pressure(Some(12 * gib), Some(4 * gib)),
            VramPressureLevel::None
        );
        assert_eq!(
            classify_vram_pressure(Some(10 * gib), Some(8 * gib)),
            VramPressureLevel::Elevated
        );
        assert_eq!(
            classify_vram_pressure(Some(2 * gib), Some(gib + 1)),
            VramPressureLevel::Elevated
        );
        assert_eq!(
            classify_vram_pressure(Some(10 * gib), Some(9 * gib)),
            VramPressureLevel::Critical
        );
        assert_eq!(
            classify_vram_pressure(Some(2 * gib), Some(2 * gib - 256 * 1_024 * 1_024)),
            VramPressureLevel::Critical
        );
        assert_eq!(
            classify_vram_pressure(Some(8 * gib), Some(9 * gib)),
            VramPressureLevel::Critical
        );
        assert_eq!(VramPressureLevel::from_u8(0), VramPressureLevel::None);
        assert_eq!(VramPressureLevel::from_u8(1), VramPressureLevel::Elevated);
        assert_eq!(VramPressureLevel::from_u8(99), VramPressureLevel::Critical);

        let snap = FidelityHostSnapshot {
            surface_range: TierRange::new(FidelityProfile::Flat, FidelityProfile::Optical),
            refresh_rate: RefreshRate::from_millihertz(120_000),
            adapter_kind: FidelityAdapterKind::HardwareDiscrete,
            power_source: FidelityPowerSource::Ac,
            thermal_level: FidelityThermalLevel::Nominal,
            remote_kind: FidelityRemoteKind::Local,
            probe_health: FidelityProbeHealthMap::all_ok(),
            backdrop_mode: FidelityBackdropMode::Auto,
            theme_index: 0,
            ..FidelityHostSnapshot::default()
        };
        let base = FidelityPolicyKernel::new(snap, 0).state();
        assert_eq!(base.effective, FidelityProfile::Optical);

        let none_st = apply_vram_pressure_to_control_state(base, Some(12 * gib), Some(2 * gib));
        assert_eq!(none_st, base);

        let elev_st = apply_vram_pressure_to_control_state(base, Some(10 * gib), Some(8 * gib));
        assert_eq!(elev_st.effective, FidelityProfile::Balanced);
        assert!(
            elev_st
                .clamp_mask
                .contains(FidelityClampMask::VRAM_PRESSURE)
        );
        assert_eq!(elev_st.backdrop, base.backdrop);

        let crit_st = apply_vram_pressure_to_control_state(base, Some(10 * gib), Some(9 * gib));
        assert_eq!(crit_st.effective, FidelityProfile::Flat);
        assert!(
            crit_st
                .clamp_mask
                .contains(FidelityClampMask::VRAM_PRESSURE)
        );
        assert_eq!(
            crit_st.backdrop,
            EffectiveBackdropPresentation::OpaqueOccluded
        );
    }

    #[test]
    fn ewma_u128_max_seq_pressure_and_extended_bidi_410() {
        let full = TierRange::new(FidelityProfile::Plain, FidelityProfile::Optical);
        let mut engine = MorphPolicyEngine::new(full);
        let big = u64::MAX / 2;
        engine.record_frame_time_with_budget_us(big, big, 1);
        engine.record_frame_time_with_budget_us(big, big, 2);
        assert!(engine.ewma_p95_us() > 0);

        let base = HostCapabilitySnapshot::default();
        let slider = MorphSliderState::default();
        let events = [
            ExternalPressureEvent {
                seq: 10,
                psi_some_avg10_bps: 9_000,
                available_bytes: 1_000,
                llm_active: true,
                vram_budget_bytes: None,
                vram_usage_bytes: None,
            },
            ExternalPressureEvent {
                seq: 2,
                psi_some_avg10_bps: 0,
                available_bytes: 64 * 1024 * 1024 * 1024,
                llm_active: false,
                vram_budget_bytes: None,
                vram_usage_bytes: None,
            },
        ];
        let mut eval_engine = MorphPolicyEngine::new(full);
        let intent = eval_engine.evaluate(&base, &slider, &events, 100);
        assert_ne!(intent.profile, FidelityProfile::Optical);

        for bad in ["a\u{2028}b", "a\u{2029}b", "a\u{2060}b"] {
            assert!(
                has_control_or_bidi(bad),
                "expected has_control_or_bidi to reject {bad:?}"
            );
        }
    }

    #[test]
    fn vram_pressure_clamp_elevated_critical_none_and_override() {
        let gib = 1_073_741_824u64;
        let full = TierRange::new(FidelityProfile::Plain, FidelityProfile::Optical);
        let healthy = HostCapabilitySnapshot {
            display_refresh_mhz: 144_000,
            vrr_capable: Some(true),
            oled_panel_hint: Some(false),
            gpu_kind: GpuAdapterKind::Discrete,
            supports_verified_backdrop_blur: true,
            total_ram_bytes: Some(32 * gib),
            available_ram_bytes: Some(24 * gib),
            vram_budget_bytes: Some(12 * gib),
            vram_usage_bytes: Some(2 * gib),
            power_source: PowerSource::Ac,
            thermal_state: ThermalLevel::Nominal,
            psi_some_avg10_bps: 0,
            remote_session: RemoteKind::Local,
            os_reduced_motion: false,
            os_reduced_transparency: false,
            high_contrast: false,
            true_black_oled: false,
            backdrop_mode: BackdropMode::Auto,
            display_color_space: DisplayColorSpace::Srgb,
            max_refresh_hz: None,
            org_mdm_max_fidelity: None,
            health: ProbeHealthMap::all_live(),
        };
        let slider = MorphSliderState {
            auto: false,
            level_pct: FidelityProfile::Optical.default_level_pct(),
            preferred_profile: Some(FidelityProfile::Optical),
            ..MorphSliderState::default()
        };

        // 1. Unknown usage does not clamp.
        let mut no_usage = healthy.clone();
        no_usage.vram_usage_bytes = None;
        let mut eng = MorphPolicyEngine::new(full);
        assert_eq!(
            eng.evaluate(&no_usage, &slider, &[], 0).profile,
            FidelityProfile::Balanced
        );
        eng.evaluate(&no_usage, &slider, &[], 5_500);
        eng.evaluate(&no_usage, &slider, &[], 11_500);
        assert_eq!(
            eng.last_clamp_reason(),
            None,
            "missing VRAM usage must not clamp"
        );

        // 2. Elevated (85% used) caps to Balanced with VramPressure (rate-limited).
        let mut elevated = healthy.clone();
        elevated.vram_usage_bytes = Some((12 * gib * 85) / 100);
        let mut eng_elev = MorphPolicyEngine::new(full);
        // Step up to Optical first when healthy (Balanced -> Layered -> Optical).
        for t in [0u64, 5_500, 6_000, 11_500] {
            eng_elev.evaluate(&healthy, &slider, &[], t);
        }
        assert_eq!(eng_elev.active_profile(), FidelityProfile::Optical);
        // Immediate non-critical tick within 350 ms stays Optical (rate-limited).
        assert_eq!(
            eng_elev.evaluate(&elevated, &slider, &[], 11_600).profile,
            FidelityProfile::Optical
        );
        // After 350 ms, soft drop clamps to Balanced with VramPressure.
        assert_eq!(
            eng_elev.evaluate(&elevated, &slider, &[], 12_000).profile,
            FidelityProfile::Balanced
        );
        assert_eq!(
            eng_elev.last_clamp_reason(),
            Some(ClampReason::VramPressure)
        );

        // 3. Critical (92% used or < 512 MiB free) drops immediately to Flat.
        let mut crit = healthy.clone();
        crit.vram_usage_bytes = Some((12 * gib * 92) / 100);
        assert_eq!(
            eng_elev.evaluate(&crit, &slider, &[], 12_050).profile,
            FidelityProfile::Flat
        );
        assert_eq!(
            eng_elev.last_clamp_reason(),
            Some(ClampReason::VramPressure)
        );

        // 4. ExternalPressureEvent VRAM overrides healthy HostCapabilitySnapshot VRAM.
        let mut eng_ov = MorphPolicyEngine::new(full);
        let ev = [ExternalPressureEvent {
            seq: 1,
            psi_some_avg10_bps: 0,
            available_bytes: 24 * gib,
            llm_active: false,
            vram_budget_bytes: Some(8 * gib),
            vram_usage_bytes: Some(8 * gib - 256 * 1024 * 1024),
        }];
        assert_eq!(
            eng_ov.evaluate(&healthy, &slider, &ev, 0).profile,
            FidelityProfile::Flat
        );
        assert_eq!(eng_ov.last_clamp_reason(), Some(ClampReason::VramPressure));
    }

    #[test]
    fn adr0034_morph_guard_rejects_fillers_and_interlinear() {
        assert!(has_control_or_bidi("a\u{3164}b"));
        assert!(has_control_or_bidi("a\u{FFA0}b"));
        assert!(has_control_or_bidi("a\u{FFF9}b"));
        assert!(!has_control_or_bidi("auto"));
    }
}

#[cfg(test)]
mod morph_hardening_tests {
    use super::*;

    #[test]
    fn frame_samples_stay_bounded_and_ewma_never_overflows() {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        for _ in 0..640 {
            engine.record_frame_time_with_budget_us(u64::MAX / 2, u64::MAX / 2, 1_000);
        }
        assert!(engine.ewma_p95_us() > 0);

        // Backward clock jump clears stale future samples instead of retaining stale histogram state.
        engine.record_frame_time_us(4_000, 500);
        assert_eq!(engine.sample_count, 0);
    }

    #[test]
    fn evaluate_selects_highest_seq_pressure_and_blocks_invisible_chars() {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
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
                vram_budget_bytes: None,
                vram_usage_bytes: None,
            },
            ExternalPressureEvent {
                seq: 2,
                psi_some_avg10_bps: 0,
                available_bytes: 32 * 1024 * 1024 * 1024,
                llm_active: false,
                vram_budget_bytes: None,
                vram_usage_bytes: None,
            },
        ];
        let intent = engine.evaluate(&snap, &slider, &events, 1_000);
        assert_eq!(intent.profile, FidelityProfile::Flat);
        assert!(SurfaceProfilePref::parse_loose("full\u{2060}").is_none());
        assert!(SurfaceProfilePref::parse_loose("full\u{2028}").is_none());
    }

    #[test]
    fn manual_slider_step_bypasses_hysteresis_and_enforces_safety_caps() {
        let mut engine = MorphPolicyEngine::new(TierRange::new(
            FidelityProfile::Flat,
            FidelityProfile::Optical,
        ));
        let healthy = HostCapabilitySnapshot {
            display_refresh_mhz: 120_000,
            gpu_kind: GpuAdapterKind::Discrete,
            supports_verified_backdrop_blur: true,
            total_ram_bytes: Some(32 * 1024 * 1024 * 1024),
            available_ram_bytes: Some(24 * 1024 * 1024 * 1024),
            vram_budget_bytes: Some(12 * 1024 * 1024 * 1024),
            vram_usage_bytes: Some(1024 * 1024 * 1024),
            power_source: PowerSource::Ac,
            thermal_state: ThermalLevel::Nominal,
            remote_session: RemoteKind::Local,
            backdrop_mode: BackdropMode::Auto,
            health: ProbeHealthMap::all_live(),
            ..HostCapabilitySnapshot::default()
        };
        let pick_layered = MorphSliderState {
            auto: false,
            level_pct: FidelityProfile::Layered.default_level_pct(),
            preferred_profile: Some(FidelityProfile::Layered),
            ..MorphSliderState::default()
        };
        // Normal evaluate stays at the engine's Balanced initial tier (no step-up yet).
        assert_eq!(
            engine
                .evaluate(&healthy, &pick_layered, &[], 10_000)
                .profile,
            FidelityProfile::Balanced
        );
        // Manual step jumps directly to Layered at now_ms = 10_000 (bypasses 5s hysteresis).
        let raised = engine.apply_manual_slider_step(&healthy, &pick_layered, &[], 10_000);
        assert_eq!(raised.profile, FidelityProfile::Layered);
        assert!(raised.blur_enabled);
        assert_eq!(engine.transition_count(), 1);

        // Manual demotion to Flat is also immediate.
        let pick_flat = MorphSliderState {
            auto: false,
            level_pct: FidelityProfile::Flat.default_level_pct(),
            preferred_profile: Some(FidelityProfile::Flat),
            ..MorphSliderState::default()
        };
        let lowered = engine.apply_manual_slider_step(&healthy, &pick_flat, &[], 10_050);
        assert_eq!(lowered.profile, FidelityProfile::Flat);
        assert!(!lowered.blur_enabled);

        // Safety ceilings (BatterySaver, HighContrast, OrgMdmCap) still clamp manual picks.
        let pick_optical = MorphSliderState {
            auto: false,
            level_pct: FidelityProfile::Optical.default_level_pct(),
            preferred_profile: Some(FidelityProfile::Optical),
            ..MorphSliderState::default()
        };
        let mut battery = healthy.clone();
        battery.power_source = PowerSource::Battery;
        assert_eq!(
            engine
                .apply_manual_slider_step(&battery, &pick_optical, &[], 10_100)
                .profile,
            FidelityProfile::Balanced
        );
        assert_eq!(engine.last_clamp_reason(), Some(ClampReason::BatterySaver));

        let mut hc = healthy.clone();
        hc.high_contrast = true;
        assert_eq!(
            engine
                .apply_manual_slider_step(&hc, &pick_optical, &[], 10_150)
                .profile,
            FidelityProfile::Flat
        );
        assert_eq!(engine.last_clamp_reason(), Some(ClampReason::HighContrast));

        let mut mdm = healthy;
        mdm.org_mdm_max_fidelity = Some(FidelityProfile::Balanced);
        assert_eq!(
            engine
                .apply_manual_slider_step(&mdm, &pick_optical, &[], 10_200)
                .profile,
            FidelityProfile::Balanced
        );
        assert_eq!(engine.last_clamp_reason(), Some(ClampReason::OrgMdmCap));
    }

    #[test]
    fn probe_health_mask_sets_expected_bits() {
        assert_eq!(probe_health_mask(&ProbeHealthMap::all_live()), 0b0111_1111);
        let h = ProbeHealthMap {
            display: ProbeHealth::Live,
            thermal: ProbeHealth::Live,
            accessibility: ProbeHealth::Live,
            ..ProbeHealthMap::default()
        };
        assert_eq!(probe_health_mask(&h), (1 << 0) | (1 << 4) | (1 << 6));
    }
}
