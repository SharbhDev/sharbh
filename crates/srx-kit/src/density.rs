//! Orthogonal 3-mode UI spacing density (`Compact`, `Normal`, `Comfortable`).
//!
//! Controls layout spacing tokens on the `4 px` base grid without altering font sizes.
//! Independent of `WorkspaceMode` (`ThreadFirst` / `IdeFull`) and `FidelityProfile` (`F0`–`F4`).

use crate::breakpoints::BreakpointClass;
use serde::{Deserialize, Serialize};
pub use srx_proto::{FidelityProfile, UiDensity};

/// Returns the canonical concentric card corner radius in logical pixels for one [`FidelityProfile`].
#[must_use]
pub const fn morph_card_radius_px(profile: FidelityProfile) -> u16 {
    match profile {
        FidelityProfile::Plain => 0,
        FidelityProfile::Solid => 4,
        FidelityProfile::Flat => 8,
        FidelityProfile::Balanced => 12,
        FidelityProfile::Layered | FidelityProfile::Optical => 14,
    }
}

/// Returns the canonical concentric control corner radius in logical pixels for one [`FidelityProfile`].
#[must_use]
pub const fn morph_control_radius_px(profile: FidelityProfile) -> u16 {
    match profile {
        FidelityProfile::Plain => 0,
        FidelityProfile::Solid => 3,
        FidelityProfile::Flat => 8,
        FidelityProfile::Balanced | FidelityProfile::Layered | FidelityProfile::Optical => 10,
    }
}

/// Returns the concentric inner corner radius (`3 px` inset from control radius).
#[must_use]
pub const fn morph_inner_radius_px(profile: FidelityProfile) -> u16 {
    match profile {
        FidelityProfile::Plain => 0,
        FidelityProfile::Solid => 2,
        FidelityProfile::Flat => 5,
        FidelityProfile::Balanced | FidelityProfile::Layered | FidelityProfile::Optical => 7,
    }
}

/// Returns the static badge corner radius in logical pixels for one [`FidelityProfile`].
#[must_use]
pub const fn morph_badge_radius_px(profile: FidelityProfile) -> u16 {
    match profile {
        FidelityProfile::Plain => 0,
        FidelityProfile::Solid => 2,
        FidelityProfile::Flat => 4,
        FidelityProfile::Balanced | FidelityProfile::Layered | FidelityProfile::Optical => 6,
    }
}

/// Returns the full-pill corner radius in logical pixels for one [`FidelityProfile`].
#[must_use]
pub const fn morph_pill_radius_px(profile: FidelityProfile) -> u16 {
    match profile {
        FidelityProfile::Plain => 0,
        FidelityProfile::Solid => 4,
        FidelityProfile::Flat
        | FidelityProfile::Balanced
        | FidelityProfile::Layered
        | FidelityProfile::Optical => 999,
    }
}

/// Canonical color-mode preference across all six Sharbh surfaces (`System` by default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePolarityMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePolarityMode {
    /// Returns the canonical snake_case label for this polarity mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// Cycles polarity (`System -> Light -> Dark -> System`).
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    /// Resolves whether a light palette should be active given the OS preference.
    #[must_use]
    pub const fn resolve_prefers_light(self, os_prefers_light: bool) -> bool {
        match self {
            Self::System => os_prefers_light,
            Self::Light => true,
            Self::Dark => false,
        }
    }
}

/// Resolves the default Sharbh theme slug for `mode` and the host OS appearance.
#[must_use]
pub const fn resolve_sharbh_theme_slug(
    mode: ThemePolarityMode,
    os_prefers_light: bool,
) -> &'static str {
    if mode.resolve_prefers_light(os_prefers_light) {
        "sharbh-light"
    } else {
        "sharbh-dark"
    }
}

/// Parses `COLORFGBG` (`fg;bg` or `fg;extra;bg`) into `Some(prefers_dark)`.
///
/// Uses the final semicolon-separated ANSI color index: `7` or `15` indicates a light
/// terminal background (`Some(false)`), `0..=6` or `8..=14` indicates dark (`Some(true)`),
/// and missing or invalid values return `None`.
#[must_use]
pub fn detect_terminal_prefers_dark_from_colorfgbg(raw: Option<&str>) -> Option<bool> {
    let value = raw?.trim();
    if value.is_empty() {
        return None;
    }
    let bg_token = value.rsplit(';').next()?.trim();
    let idx = bg_token.parse::<u16>().ok()?;
    match idx {
        7 | 15 => Some(false),
        0..=6 | 8..=14 => Some(true),
        _ => None,
    }
}

/// Probes the terminal background polarity from `COLORFGBG` without spawning subprocesses.
#[must_use]
pub fn detect_terminal_prefers_dark() -> Option<bool> {
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let raw = std::env::var("COLORFGBG").ok();
        detect_terminal_prefers_dark_from_colorfgbg(raw.as_deref())
    }
}

/// Antigravity pill, chip, and button padding metrics scaled by [`UiDensity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PillPaddingMetrics {
    pub badge_px: u16,
    pub badge_py: u16,
    pub chip_px: u16,
    pub chip_py: u16,
    pub btn_px: u16,
    pub btn_py: u16,
    pub hero_btn_px: u16,
    pub hero_btn_py: u16,
    pub btn_gap_px: u16,
    pub tab_gap_px: u16,
}

const COMPACT_PILL_PADDING: PillPaddingMetrics = PillPaddingMetrics {
    badge_px: 8,
    badge_py: 2,
    chip_px: 8,
    chip_py: 3,
    btn_px: 10,
    btn_py: 4,
    hero_btn_px: 12,
    hero_btn_py: 5,
    btn_gap_px: 6,
    tab_gap_px: 4,
};

const NORMAL_PILL_PADDING: PillPaddingMetrics = PillPaddingMetrics {
    badge_px: 10,
    badge_py: 3,
    chip_px: 10,
    chip_py: 4,
    btn_px: 14,
    btn_py: 6,
    hero_btn_px: 16,
    hero_btn_py: 7,
    btn_gap_px: 8,
    tab_gap_px: 6,
};

const COMFORTABLE_PILL_PADDING: PillPaddingMetrics = PillPaddingMetrics {
    badge_px: 14,
    badge_py: 5,
    chip_px: 14,
    chip_py: 6,
    btn_px: 18,
    btn_py: 9,
    hero_btn_px: 20,
    hero_btn_py: 10,
    btn_gap_px: 12,
    tab_gap_px: 8,
};

/// Returns the pre-compiled `.rodata` pill/chip/button padding metrics for `density`.
#[must_use]
pub const fn pill_padding_metrics(density: UiDensity) -> PillPaddingMetrics {
    match density {
        UiDensity::Compact => COMPACT_PILL_PADDING,
        UiDensity::Normal => NORMAL_PILL_PADDING,
        UiDensity::Comfortable => COMFORTABLE_PILL_PADDING,
    }
}

/// Orthogonal resting chrome visibility posture (`design/minimal.md`).
///
/// Independent of [`crate::WorkspaceMode`], [`FidelityProfile`], and [`UiDensity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromePosture {
    /// Default pure-canvas mode: hide bars, outer borders, and secondary pills at rest.
    #[default]
    Canvas,
    /// Calm quiet shell: keep compact top chrome and hide secondary panels and borders.
    Quiet,
    /// Keep user-selected chrome visible inside layout budgets.
    Pinned,
}

impl ChromePosture {
    /// All canonical chrome postures in progression order.
    pub const ALL: [Self; 3] = [Self::Canvas, Self::Quiet, Self::Pinned];

    /// Returns the canonical lowercase TOML/YAML slug for this posture.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Canvas => "canvas",
            Self::Quiet => "quiet",
            Self::Pinned => "pinned",
        }
    }

    /// Parses a posture slug strictly while rejecting control and BiDi characters.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        if raw.chars().any(srx_proto::is_invisible_or_control) {
            return None;
        }
        match raw.trim().to_ascii_lowercase().as_str() {
            "canvas" => Some(Self::Canvas),
            "quiet" => Some(Self::Quiet),
            "pinned" => Some(Self::Pinned),
            _ => None,
        }
    }
}

/// Bitmask of `PartRegion` slots hidden at rest and revealed as zero-reflow overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EphemeralSurfaceMask {
    pub hide_top_bar: bool,
    pub hide_workspace_rail: bool,
    pub hide_tool_drawer: bool,
    pub hide_terminal_dock: bool,
    pub hide_status_bar: bool,
    pub hide_outer_borders: bool,
}

impl EphemeralSurfaceMask {
    /// Pure-canvas resting mask: hide all six chrome and border slots.
    pub const CANVAS: Self = Self {
        hide_top_bar: true,
        hide_workspace_rail: true,
        hide_tool_drawer: true,
        hide_terminal_dock: true,
        hide_status_bar: true,
        hide_outer_borders: true,
    };

    /// Quiet shell resting mask: keep compact bars and hide drawers and outer borders.
    pub const QUIET: Self = Self {
        hide_top_bar: false,
        hide_workspace_rail: false,
        hide_tool_drawer: true,
        hide_terminal_dock: true,
        hide_status_bar: false,
        hide_outer_borders: true,
    };

    /// Pinned resting mask: show all chrome slots inside layout budgets.
    pub const PINNED: Self = Self {
        hide_top_bar: false,
        hide_workspace_rail: false,
        hide_tool_drawer: false,
        hide_terminal_dock: false,
        hide_status_bar: false,
        hide_outer_borders: false,
    };

    /// Read-only TV kiosk mask (`INV-SURF-10`): zero interactive chrome or decorative borders.
    pub const TV_KIOSK: Self = Self::CANVAS;

    /// Returns the default resting mask for `posture`.
    #[must_use]
    pub const fn for_posture(posture: ChromePosture) -> Self {
        match posture {
            ChromePosture::Canvas => Self::CANVAS,
            ChromePosture::Quiet => Self::QUIET,
            ChromePosture::Pinned => Self::PINNED,
        }
    }

    /// Helper used by `#[serde(default)]` on [`MinimalShellState::mask`].
    #[must_use]
    pub const fn canvas_default() -> Self {
        Self::CANVAS
    }
}

/// Conditions that pierce [`ChromePosture::Canvas`] unconditionally (`Zone-0` and safety signals).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Zone0PinReason {
    SafetyCapsulePending,
    PtyRawLockActive,
    BestEffortConfinement,
    CloudEgressActive,
    OfflineError,
    /// `INV-SURF-02` rejected repo overrides, trust-blocked actions, open gates, or safe-mode plugins.
    PolicyOrTrustBlocked,
    /// Live mic/AV capture, elevated autonomy mode, or tainted context.
    LiveCaptureOrAutonomy,
    /// Circuit breaker open, BYO proxy injected, or quota `Draining` / `429` cooldown.
    QuotaOrBreakerDegraded,
}

impl Zone0PinReason {
    /// All canonical `Zone-0` pin reasons in deterministic bit order.
    pub const ALL: [Self; 8] = [
        Self::SafetyCapsulePending,
        Self::PtyRawLockActive,
        Self::BestEffortConfinement,
        Self::CloudEgressActive,
        Self::OfflineError,
        Self::PolicyOrTrustBlocked,
        Self::LiveCaptureOrAutonomy,
        Self::QuotaOrBreakerDegraded,
    ];

    /// Returns the stable bitmask flag for this reason.
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::SafetyCapsulePending => 1 << 0,
            Self::PtyRawLockActive => 1 << 1,
            Self::BestEffortConfinement => 1 << 2,
            Self::CloudEgressActive => 1 << 3,
            Self::OfflineError => 1 << 4,
            Self::PolicyOrTrustBlocked => 1 << 5,
            Self::LiveCaptureOrAutonomy => 1 << 6,
            Self::QuotaOrBreakerDegraded => 1 << 7,
        }
    }

    /// Returns the canonical lowercase slug for this reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafetyCapsulePending => "safety_capsule_pending",
            Self::PtyRawLockActive => "pty_raw_lock_active",
            Self::BestEffortConfinement => "best_effort_confinement",
            Self::CloudEgressActive => "cloud_egress_active",
            Self::OfflineError => "offline_error",
            Self::PolicyOrTrustBlocked => "policy_or_trust_blocked",
            Self::LiveCaptureOrAutonomy => "live_capture_or_autonomy",
            Self::QuotaOrBreakerDegraded => "quota_or_breaker_degraded",
        }
    }
}

/// Input event class that reveals ephemeral chrome without layout shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromeRevealTrigger {
    PointerEdgeDwell,
    TrackpadSwipe,
    KeyboardPeek,
    ScrollPullUp,
    FocusLandmark,
    AttentionAlert,
}

impl ChromeRevealTrigger {
    /// Returns the canonical lowercase slug for this reveal trigger.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PointerEdgeDwell => "pointer_edge_dwell",
            Self::TrackpadSwipe => "trackpad_swipe",
            Self::KeyboardPeek => "keyboard_peek",
            Self::ScrollPullUp => "scroll_pull_up",
            Self::FocusLandmark => "focus_landmark",
            Self::AttentionAlert => "attention_alert",
        }
    }
}

/// Six native client surfaces governed by [`resolve_chrome_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromePolicySurface {
    Cli,
    Tui,
    Desktop,
    Web,
    Mobile,
    TvKiosk,
}

impl ChromePolicySurface {
    /// All six Sharbh surfaces in deterministic order.
    pub const ALL: [Self; 6] = [
        Self::Cli,
        Self::Tui,
        Self::Desktop,
        Self::Web,
        Self::Mobile,
        Self::TvKiosk,
    ];

    /// Returns the canonical lowercase slug for this surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Tui => "tui",
            Self::Desktop => "desktop",
            Self::Web => "web",
            Self::Mobile => "mobile",
            Self::TvKiosk => "tv_kiosk",
        }
    }
}

/// Highest-precedence rule that produced a [`ResolvedChromePolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromePolicyOverride {
    TvKioskLock,
    Zone0SafetyPierce,
    AccessibilityFloor,
    UserGlobal,
    Default,
}

impl ChromePolicyOverride {
    /// Returns the canonical lowercase slug for this override reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TvKioskLock => "tv_kiosk_lock",
            Self::Zone0SafetyPierce => "zone0_safety_pierce",
            Self::AccessibilityFloor => "accessibility_floor",
            Self::UserGlobal => "user_global",
            Self::Default => "default",
        }
    }
}

/// Pure-data input to [`resolve_chrome_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromePolicyInput {
    pub surface: ChromePolicySurface,
    pub requested_posture: Option<ChromePosture>,
    pub from_repo_config: bool,
    pub pin_reasons: u8,
    pub auto_hc: bool,
    pub reduced_motion: bool,
    pub accesskit_active: bool,
    pub tabs_auto_hide: Option<bool>,
    pub status_bar_auto_hide: Option<bool>,
}

impl Default for ChromePolicyInput {
    fn default() -> Self {
        Self {
            surface: ChromePolicySurface::Desktop,
            requested_posture: None,
            from_repo_config: false,
            pin_reasons: 0,
            auto_hc: false,
            reduced_motion: false,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        }
    }
}

/// Effective chrome visibility policy resolved across all six surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedChromePolicy {
    pub effective_posture: ChromePosture,
    pub mask: EphemeralSurfaceMask,
    pub override_reason: ChromePolicyOverride,
    pub zone0_pierced: bool,
    pub pin_reasons: u8,
    pub restore_hc_hairlines: bool,
    pub accesskit_landmarks_always_reachable: bool,
    pub reveal_duration_ms: u16,
    pub tabs_auto_hide: bool,
    pub status_bar_auto_hide: bool,
    pub repo_override_rejected: bool,
}

/// Standard edge-dwell reveal latency (`ms`, grounded in Miller 1968).
pub const CHROME_REVEAL_DWELL_MS: u16 = 150;

/// Standard overlay auto-dismiss grace period (`ms`).
pub const CHROME_DISMISS_GRACE_MS: u16 = 300;

/// Standard `Zone-0` `SafetyCapsule` anti-accidental-click dwell guard (`ms`, `VER-SURF-27`).
pub const CHROME_ZONE0_DWELL_MS: u16 = 500;

/// Resolves the effective pure-canvas chrome policy with fail-closed precedence (`design/minimal.md`).
///
/// Precedence (highest wins): `TvKioskLock` (`INV-SURF-10`) > `Zone0SafetyPierce` (`VER-SURF-27`)
/// `> AccessibilityFloor` (`P-14`) > `UserGlobal` (`~/.config/srx/config.toml`) > `Default`.
/// Repository configs (`from_repo_config = true`) are always rejected (`INV-SURF-02`).
#[must_use]
pub const fn resolve_chrome_policy(input: ChromePolicyInput) -> ResolvedChromePolicy {
    let restore_hc_hairlines = input.auto_hc || input.accesskit_active;
    let zone0_pierced = input.pin_reasons != 0;

    if matches!(input.surface, ChromePolicySurface::TvKiosk) {
        let mut mask = EphemeralSurfaceMask::TV_KIOSK;
        if restore_hc_hairlines {
            mask.hide_outer_borders = false;
        }
        return ResolvedChromePolicy {
            effective_posture: ChromePosture::Canvas,
            mask,
            override_reason: ChromePolicyOverride::TvKioskLock,
            zone0_pierced,
            pin_reasons: input.pin_reasons,
            restore_hc_hairlines,
            accesskit_landmarks_always_reachable: input.accesskit_active,
            reveal_duration_ms: 0,
            tabs_auto_hide: true,
            status_bar_auto_hide: true,
            repo_override_rejected: input.from_repo_config,
        };
    }

    let repo_override_rejected = input.from_repo_config
        && (input.requested_posture.is_some()
            || input.tabs_auto_hide.is_some()
            || input.status_bar_auto_hide.is_some());

    let (user_posture, tabs_auto_hide, status_bar_auto_hide, used_user_global) =
        if input.from_repo_config {
            (ChromePosture::Canvas, true, true, false)
        } else {
            let posture = match input.requested_posture {
                Some(p) => p,
                None => ChromePosture::Canvas,
            };
            let default_auto_hide = matches!(posture, ChromePosture::Canvas);
            let tabs = match input.tabs_auto_hide {
                Some(v) => v,
                None => default_auto_hide,
            };
            let status = match input.status_bar_auto_hide {
                Some(v) => v,
                None => default_auto_hide,
            };
            let has_user_pref = input.requested_posture.is_some()
                || input.tabs_auto_hide.is_some()
                || input.status_bar_auto_hide.is_some();
            (posture, tabs, status, has_user_pref)
        };

    let mut mask = EphemeralSurfaceMask::for_posture(user_posture);
    mask.hide_workspace_rail =
        tabs_auto_hide && matches!(user_posture, ChromePosture::Canvas | ChromePosture::Quiet);
    mask.hide_status_bar = status_bar_auto_hide;
    if restore_hc_hairlines {
        mask.hide_outer_borders = false;
    }

    let reveal_duration_ms = if input.reduced_motion {
        0
    } else {
        CHROME_REVEAL_DWELL_MS
    };

    let override_reason = if zone0_pierced {
        ChromePolicyOverride::Zone0SafetyPierce
    } else if input.auto_hc || input.reduced_motion || input.accesskit_active {
        ChromePolicyOverride::AccessibilityFloor
    } else if used_user_global {
        ChromePolicyOverride::UserGlobal
    } else {
        ChromePolicyOverride::Default
    };

    ResolvedChromePolicy {
        effective_posture: user_posture,
        mask,
        override_reason,
        zone0_pierced,
        pin_reasons: input.pin_reasons,
        restore_hc_hairlines,
        accesskit_landmarks_always_reachable: input.accesskit_active,
        reveal_duration_ms,
        tabs_auto_hide,
        status_bar_auto_hide,
        repo_override_rejected,
    }
}

/// Single-source canonical UI defaults shared across all six Sharbh surfaces.
///
/// Hardware/accessibility clamps (such as 10-foot TV `Comfortable` density or
/// terminal `F0` tier range) derive from these base defaults via [`resolve_effective_density`]
/// and [`crate::morph::TierRange`] rather than diverging at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceDefaults {
    pub theme_slug: &'static str,
    pub theme_mode: ThemePolarityMode,
    pub density: UiDensity,
    pub morph_auto: bool,
    pub fidelity: FidelityProfile,
    pub chrome_posture: ChromePosture,
    pub workspace_mode: crate::WorkspaceMode,
    pub card_radius_px: u16,
    pub control_radius_px: u16,
    pub inner_radius_px: u16,
    pub badge_radius_px: u16,
    pub pill_radius_px: u16,
    pub segmented_inset_px: u16,
    pub control_min_height_px: u16,
    pub touch_min_target_px: u16,
    pub tv_min_target_px: u16,
}

/// Canonical default appearance, mode, and concentric widget geometry across all 6 surfaces.
pub const CANONICAL_SURFACE_DEFAULTS: SurfaceDefaults = SurfaceDefaults {
    theme_slug: "sharbh-dark",
    theme_mode: ThemePolarityMode::System,
    density: UiDensity::Normal,
    morph_auto: true,
    fidelity: FidelityProfile::Balanced,
    chrome_posture: ChromePosture::Canvas,
    workspace_mode: crate::WorkspaceMode::ThreadFirst,
    card_radius_px: morph_card_radius_px(FidelityProfile::Balanced),
    control_radius_px: morph_control_radius_px(FidelityProfile::Balanced),
    inner_radius_px: morph_inner_radius_px(FidelityProfile::Balanced),
    badge_radius_px: morph_badge_radius_px(FidelityProfile::Balanced),
    pill_radius_px: morph_pill_radius_px(FidelityProfile::Balanced),
    segmented_inset_px: 3,
    control_min_height_px: 34,
    touch_min_target_px: 44,
    tv_min_target_px: 64,
};

/// Base spatial grid unit in logical pixels (`brand/tokens.toml` `[spacing] unit_px = 4`).
pub const DENSITY_UNIT_PX: u16 = 4;

/// Maximum retained [`DensityTransitionRecord`] entries inside `SrxCapRing`.
pub const MAX_DENSITY_TRANSITION_RECORDS: usize = 10;

/// Pre-compiled layout spacing metrics for one [`UiDensity`] preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DensityMetrics {
    pub unit_px: u16,
    pub scale_bps: u16,
    pub card_pad_px: u16,
    pub section_gap_px: u16,
    pub item_gap_px: u16,
    pub row_px: u16,
    pub row_py: u16,
    pub tab_h_px: u16,
    pub row_h_px: u16,
    /// Zone-0 `SafetyCapsule` padding, clamped `>= Normal`.
    pub capsule_pad_px: u16,
    /// Zone-0 `SafetyCapsule` gap, clamped `>= Normal`.
    pub capsule_gap_px: u16,
}

const COMPACT_METRICS: DensityMetrics = DensityMetrics {
    unit_px: DENSITY_UNIT_PX,
    scale_bps: 6_250,
    card_pad_px: 4,
    section_gap_px: 4,
    item_gap_px: 4,
    row_px: 6,
    row_py: 2,
    tab_h_px: 26,
    row_h_px: 28,
    // Zone-0 SafetyCapsule stays clamped >= Normal.
    capsule_pad_px: 12,
    capsule_gap_px: 8,
};

const NORMAL_METRICS: DensityMetrics = DensityMetrics {
    unit_px: DENSITY_UNIT_PX,
    scale_bps: 10_000,
    card_pad_px: 12,
    section_gap_px: 16,
    item_gap_px: 8,
    row_px: 12,
    row_py: 6,
    tab_h_px: 32,
    row_h_px: 36,
    capsule_pad_px: 12,
    capsule_gap_px: 8,
};

const COMFORTABLE_METRICS: DensityMetrics = DensityMetrics {
    unit_px: DENSITY_UNIT_PX,
    scale_bps: 15_000,
    card_pad_px: 24,
    section_gap_px: 28,
    item_gap_px: 16,
    row_px: 20,
    row_py: 12,
    tab_h_px: 40,
    row_h_px: 48,
    capsule_pad_px: 20,
    capsule_gap_px: 16,
};

/// Returns the pre-compiled `.rodata` spacing metrics for `density`.
#[must_use]
pub const fn density_metrics(density: UiDensity) -> DensityMetrics {
    match density {
        UiDensity::Compact => COMPACT_METRICS,
        UiDensity::Normal => NORMAL_METRICS,
        UiDensity::Comfortable => COMFORTABLE_METRICS,
    }
}

/// Returns the effective hit-test height in points for iOS/macOS/TV (`max(row_h, min_touch_target_pt)`).
#[must_use]
pub const fn effective_touch_target_pt(density: UiDensity, breakpoint: BreakpointClass) -> u16 {
    let row_h = density_metrics(density).row_h_px;
    let floor = breakpoint.min_touch_target_pt();
    if row_h >= floor { row_h } else { floor }
}

/// Returns the effective hit-test height in dp for Android (`max(row_h, min_touch_target_android_dp)`).
#[must_use]
pub const fn effective_touch_target_android_dp(
    density: UiDensity,
    breakpoint: BreakpointClass,
) -> u16 {
    let row_h = density_metrics(density).row_h_px;
    let floor = breakpoint.min_touch_target_android_dp();
    if row_h >= floor { row_h } else { floor }
}

/// Target platform family for Stage 4 cross-OS window controls (`design/canvas.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowChromePlatform {
    MacOs,
    Windows,
    Linux,
    Other,
}

/// Platform window decoration mode mapped from GPUI `Decorations`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowDecorationMode {
    Server,
    Client,
}

/// Pure-data input to [`resolve_window_controls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowControlsInput {
    pub platform: WindowChromePlatform,
    pub decorations: WindowDecorationMode,
    pub is_fullscreen: bool,
    pub kiosk_tv: bool,
    pub caption_zone_hovered: bool,
    pub win_slate_mode: bool,
    pub high_contrast: bool,
    pub chrome_pinned_or_revealed: bool,
}

/// Resolved Stage 4 cross-OS caption-control visibility and macOS insets (`design/canvas.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWindowControls {
    pub reserve_macos_traffic_lights: bool,
    pub show_macos_fullscreen_reveal_anchor: bool,
    pub show_min_button: bool,
    pub show_max_button: bool,
    pub show_close_button: bool,
    pub windows_zero_ms_caption_wake: bool,
    pub windows_resting_low_chroma_max: bool,
}

/// Resolves cross-OS window controls without invisible `HTCLOSE` click traps (`design/canvas.md`).
#[must_use]
pub const fn resolve_window_controls(input: WindowControlsInput) -> ResolvedWindowControls {
    if input.kiosk_tv {
        return ResolvedWindowControls {
            reserve_macos_traffic_lights: false,
            show_macos_fullscreen_reveal_anchor: false,
            show_min_button: false,
            show_max_button: false,
            show_close_button: false,
            windows_zero_ms_caption_wake: false,
            windows_resting_low_chroma_max: false,
        };
    }
    match input.platform {
        WindowChromePlatform::MacOs => {
            let wake = input.caption_zone_hovered
                || input.high_contrast
                || input.chrome_pinned_or_revealed;
            ResolvedWindowControls {
                reserve_macos_traffic_lights: !input.is_fullscreen && wake,
                show_macos_fullscreen_reveal_anchor: input.is_fullscreen && wake,
                show_min_button: false,
                show_max_button: false,
                show_close_button: false,
                windows_zero_ms_caption_wake: false,
                windows_resting_low_chroma_max: false,
            }
        }
        WindowChromePlatform::Windows => {
            let wake_all = input.caption_zone_hovered
                || input.win_slate_mode
                || input.high_contrast
                || input.chrome_pinned_or_revealed;
            ResolvedWindowControls {
                reserve_macos_traffic_lights: false,
                show_macos_fullscreen_reveal_anchor: false,
                show_min_button: wake_all,
                show_max_button: wake_all,
                show_close_button: wake_all,
                windows_zero_ms_caption_wake: true,
                windows_resting_low_chroma_max: false,
            }
        }
        WindowChromePlatform::Linux => {
            let show_csd = matches!(input.decorations, WindowDecorationMode::Client)
                && (input.caption_zone_hovered
                    || input.high_contrast
                    || input.chrome_pinned_or_revealed);
            ResolvedWindowControls {
                reserve_macos_traffic_lights: false,
                show_macos_fullscreen_reveal_anchor: false,
                show_min_button: show_csd,
                show_max_button: show_csd,
                show_close_button: show_csd,
                windows_zero_ms_caption_wake: false,
                windows_resting_low_chroma_max: false,
            }
        }
        WindowChromePlatform::Other => ResolvedWindowControls {
            reserve_macos_traffic_lights: false,
            show_macos_fullscreen_reveal_anchor: false,
            show_min_button: false,
            show_max_button: false,
            show_close_button: false,
            windows_zero_ms_caption_wake: false,
            windows_resting_low_chroma_max: false,
        },
    }
}

/// Configuration layer that supplied the requested [`UiDensity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DensitySource {
    Default,
    UserGlobal,
    Env,
    Cli,
    OrgMdm,
    TvKioskLock,
    Interactive,
}

impl DensitySource {
    /// Returns the canonical snake_case telemetry label for this source layer.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::UserGlobal => "user_global",
            Self::Env => "env",
            Self::Cli => "cli",
            Self::OrgMdm => "org_mdm",
            Self::TvKioskLock => "tv_kiosk_lock",
            Self::Interactive => "interactive",
        }
    }
}

/// Reason why the effective [`UiDensity`] differs from the requested preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DensityClampReason {
    TvKioskLocked,
    OrgMdmLocked,
    TerminalTooNarrow,
}

impl DensityClampReason {
    /// Returns the canonical snake_case telemetry label for this clamp reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TvKioskLocked => "tv_kiosk_locked",
            Self::OrgMdmLocked => "org_mdm_locked",
            Self::TerminalTooNarrow => "terminal_too_narrow",
        }
    }
}

/// Resolved effective [`UiDensity`] together with provenance and clamp reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DensityResolution {
    pub requested: UiDensity,
    pub effective: UiDensity,
    pub source: DensitySource,
    pub clamp_reason: Option<DensityClampReason>,
    pub metrics: DensityMetrics,
}

/// Resolves effective [`UiDensity`] with precedence `TvKioskLock > OrgMdmLocked > requested`.
#[must_use]
pub const fn resolve_effective_density(
    requested: UiDensity,
    requested_source: DensitySource,
    is_tv_kiosk: bool,
    org_mdm_locked: Option<UiDensity>,
) -> DensityResolution {
    if is_tv_kiosk {
        let clamp_reason = match requested {
            UiDensity::Comfortable => None,
            UiDensity::Compact | UiDensity::Normal => Some(DensityClampReason::TvKioskLocked),
        };
        return DensityResolution {
            requested,
            effective: UiDensity::Comfortable,
            source: DensitySource::TvKioskLock,
            clamp_reason,
            metrics: COMFORTABLE_METRICS,
        };
    }
    if let Some(locked) = org_mdm_locked {
        let clamp_reason = if requested.to_u8() != locked.to_u8() {
            Some(DensityClampReason::OrgMdmLocked)
        } else {
            None
        };
        return DensityResolution {
            requested,
            effective: locked,
            source: DensitySource::OrgMdm,
            clamp_reason,
            metrics: density_metrics(locked),
        };
    }
    DensityResolution {
        requested,
        effective: requested,
        source: requested_source,
        clamp_reason: None,
        metrics: density_metrics(requested),
    }
}

/// Discrete cell-spacing parameters for `srx-tui` after viewport clamping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuiDensitySpacing {
    pub effective: UiDensity,
    pub clamp_reason: Option<DensityClampReason>,
    pub pane_gap_cells: u16,
    pub pad_x_cells: u16,
    pub pad_y_cells: u16,
    pub compact_chrome: bool,
}

/// Clamps requested [`UiDensity`] for terminal dimensions so no pane drops below `4` inner rows.
#[must_use]
pub const fn effective_tui_density(
    requested: UiDensity,
    cols: u16,
    rows: u16,
    mini_mode: bool,
) -> TuiDensitySpacing {
    effective_tui_density_for_layout(requested, cols, rows, mini_mode, false)
}

/// Clamps requested [`UiDensity`] for terminal dimensions and single-column minimal layout.
///
/// When `single_column && !mini_mode && cols >= 80 && rows >= 24`, `Normal` is preserved
/// without force-clamping to `Compact`.
#[must_use]
pub const fn effective_tui_density_for_layout(
    requested: UiDensity,
    cols: u16,
    rows: u16,
    mini_mode: bool,
    single_column: bool,
) -> TuiDensitySpacing {
    let allow_single_col_normal = single_column && !mini_mode && cols >= 80 && rows >= 24;
    if mini_mode || (!allow_single_col_normal && (rows < 32 || cols < 100)) {
        let clamp_reason = match requested {
            UiDensity::Compact => None,
            UiDensity::Normal | UiDensity::Comfortable => {
                Some(DensityClampReason::TerminalTooNarrow)
            }
        };
        return TuiDensitySpacing {
            effective: UiDensity::Compact,
            clamp_reason,
            pane_gap_cells: 0,
            pad_x_cells: 0,
            pad_y_cells: 0,
            compact_chrome: true,
        };
    }
    if (rows < 36 || cols < 110) && matches!(requested, UiDensity::Comfortable) {
        return TuiDensitySpacing {
            effective: UiDensity::Normal,
            clamp_reason: Some(DensityClampReason::TerminalTooNarrow),
            pane_gap_cells: 1,
            pad_x_cells: 1,
            pad_y_cells: 0,
            compact_chrome: false,
        };
    }
    match requested {
        UiDensity::Compact => TuiDensitySpacing {
            effective: UiDensity::Compact,
            clamp_reason: None,
            pane_gap_cells: 0,
            pad_x_cells: 0,
            pad_y_cells: 0,
            compact_chrome: true,
        },
        UiDensity::Normal => TuiDensitySpacing {
            effective: UiDensity::Normal,
            clamp_reason: None,
            pane_gap_cells: 1,
            pad_x_cells: 1,
            pad_y_cells: 0,
            compact_chrome: false,
        },
        UiDensity::Comfortable => TuiDensitySpacing {
            effective: UiDensity::Comfortable,
            clamp_reason: None,
            pane_gap_cells: 2,
            pad_x_cells: 2,
            pad_y_cells: 1,
            compact_chrome: false,
        },
    }
}

/// Drawer intent targeting one progressive-disclosure panel in [`MinimalShellState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellDrawerIntent {
    LeftRail,
    Inspector,
    Terminal,
    Diff,
}

/// Pure-data minimal shell visibility, posture, and appearance state (`design/minimal.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalShellState {
    pub left_rail_open: bool,
    pub inspector_open: bool,
    pub terminal_drawer_open: bool,
    pub diff_drawer_open: bool,
    pub fidelity: srx_proto::FidelityProfile,
    pub density: UiDensity,
    pub turn_count: u64,
    #[serde(default)]
    pub posture: ChromePosture,
    #[serde(default = "EphemeralSurfaceMask::canvas_default")]
    pub mask: EphemeralSurfaceMask,
    #[serde(default)]
    pub pin_reasons: u8,
}

impl Default for MinimalShellState {
    fn default() -> Self {
        Self::new()
    }
}

impl MinimalShellState {
    /// Creates the default pure-canvas minimal shell state with all drawers closed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            left_rail_open: false,
            inspector_open: false,
            terminal_drawer_open: false,
            diff_drawer_open: false,
            fidelity: CANONICAL_SURFACE_DEFAULTS.fidelity,
            density: CANONICAL_SURFACE_DEFAULTS.density,
            turn_count: 0,
            posture: CANONICAL_SURFACE_DEFAULTS.chrome_posture,
            mask: EphemeralSurfaceMask::CANVAS,
            pin_reasons: 0,
        }
    }

    /// Returns `true` when starter chips should display on turn 0.
    #[must_use]
    pub const fn show_turn0_starter_chips(&self) -> bool {
        self.turn_count == 0
    }

    /// Opens the drawer matching `intent`.
    pub fn open_drawer_for_intent(&mut self, intent: ShellDrawerIntent) {
        match intent {
            ShellDrawerIntent::LeftRail => self.left_rail_open = true,
            ShellDrawerIntent::Inspector => self.inspector_open = true,
            ShellDrawerIntent::Terminal => self.terminal_drawer_open = true,
            ShellDrawerIntent::Diff => self.diff_drawer_open = true,
        }
    }

    /// Advances the turn counter using saturating arithmetic.
    pub fn record_turn(&mut self) {
        self.turn_count = self.turn_count.saturating_add(1);
    }

    /// Updates the resting [`ChromePosture`] and synchronizes the default [`EphemeralSurfaceMask`].
    pub fn set_posture(&mut self, posture: ChromePosture) {
        self.posture = posture;
        self.mask = EphemeralSurfaceMask::for_posture(posture);
    }

    /// Records an active `Zone-0` pin reason that pierces `Canvas` mode unconditionally.
    pub fn pin_zone0(&mut self, reason: Zone0PinReason) {
        self.pin_reasons |= reason.bit();
    }

    /// Clears a previously active `Zone-0` pin reason.
    pub fn clear_zone0(&mut self, reason: Zone0PinReason) {
        self.pin_reasons &= !reason.bit();
    }

    /// Returns `true` when `reason` is currently pinned in `Zone-0`.
    #[must_use]
    pub const fn has_zone0_pin(&self, reason: Zone0PinReason) -> bool {
        (self.pin_reasons & reason.bit()) != 0
    }

    /// Returns `true` when any `Zone-0` pin reason is currently active.
    #[must_use]
    pub const fn has_any_zone0_pin(&self) -> bool {
        self.pin_reasons != 0
    }

    /// Resolves the effective chrome policy for `surface` and active accessibility flags.
    #[must_use]
    pub const fn resolve_policy(
        &self,
        surface: ChromePolicySurface,
        auto_hc: bool,
        reduced_motion: bool,
        accesskit_active: bool,
    ) -> ResolvedChromePolicy {
        resolve_chrome_policy(ChromePolicyInput {
            surface,
            requested_posture: Some(self.posture),
            from_repo_config: false,
            pin_reasons: self.pin_reasons,
            auto_hc,
            reduced_motion,
            accesskit_active,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        })
    }
}

/// Emits the deterministic canonical YAML golden vectors for cross-repo pure-canvas parity.
#[must_use]
pub fn canonical_minimal_chrome_vectors_yaml() -> String {
    let mut out = String::new();
    out.push_str("schema_version: 1\n");
    out.push_str(&format!(
        "default_posture: {}\n",
        CANONICAL_SURFACE_DEFAULTS.chrome_posture.as_str()
    ));
    out.push_str(&format!("reveal_dwell_ms: {CHROME_REVEAL_DWELL_MS}\n"));
    out.push_str(&format!("dismiss_grace_ms: {CHROME_DISMISS_GRACE_MS}\n"));
    out.push_str(&format!("zone0_dwell_ms: {CHROME_ZONE0_DWELL_MS}\n"));
    out.push_str("vectors:\n");

    let push_vec = |buf: &mut String, name: &str, input: ChromePolicyInput| {
        let p = resolve_chrome_policy(input);
        buf.push_str(&format!("  - name: {name}\n"));
        buf.push_str(&format!("    surface: {}\n", input.surface.as_str()));
        buf.push_str(&format!(
            "    effective_posture: {}\n",
            p.effective_posture.as_str()
        ));
        buf.push_str(&format!(
            "    override_reason: {}\n",
            p.override_reason.as_str()
        ));
        buf.push_str(&format!("    hide_top_bar: {}\n", p.mask.hide_top_bar));
        buf.push_str(&format!(
            "    hide_workspace_rail: {}\n",
            p.mask.hide_workspace_rail
        ));
        buf.push_str(&format!(
            "    hide_tool_drawer: {}\n",
            p.mask.hide_tool_drawer
        ));
        buf.push_str(&format!(
            "    hide_terminal_dock: {}\n",
            p.mask.hide_terminal_dock
        ));
        buf.push_str(&format!(
            "    hide_status_bar: {}\n",
            p.mask.hide_status_bar
        ));
        buf.push_str(&format!(
            "    hide_outer_borders: {}\n",
            p.mask.hide_outer_borders
        ));
        buf.push_str(&format!("    zone0_pierced: {}\n", p.zone0_pierced));
        buf.push_str(&format!(
            "    restore_hc_hairlines: {}\n",
            p.restore_hc_hairlines
        ));
        buf.push_str(&format!(
            "    accesskit_landmarks_always_reachable: {}\n",
            p.accesskit_landmarks_always_reachable
        ));
        buf.push_str(&format!(
            "    reveal_duration_ms: {}\n",
            p.reveal_duration_ms
        ));
        buf.push_str(&format!("    tabs_auto_hide: {}\n", p.tabs_auto_hide));
        buf.push_str(&format!(
            "    status_bar_auto_hide: {}\n",
            p.status_bar_auto_hide
        ));
        buf.push_str(&format!(
            "    repo_override_rejected: {}\n",
            p.repo_override_rejected
        ));
    };

    for surface in ChromePolicySurface::ALL {
        let name = format!("default_{}", surface.as_str());
        push_vec(
            &mut out,
            &name,
            ChromePolicyInput {
                surface,
                requested_posture: None,
                from_repo_config: false,
                pin_reasons: 0,
                auto_hc: false,
                reduced_motion: false,
                accesskit_active: false,
                tabs_auto_hide: None,
                status_bar_auto_hide: None,
            },
        );
    }

    push_vec(
        &mut out,
        "desktop_user_quiet",
        ChromePolicyInput {
            surface: ChromePolicySurface::Desktop,
            requested_posture: Some(ChromePosture::Quiet),
            from_repo_config: false,
            pin_reasons: 0,
            auto_hc: false,
            reduced_motion: false,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        },
    );

    push_vec(
        &mut out,
        "desktop_user_pinned",
        ChromePolicyInput {
            surface: ChromePolicySurface::Desktop,
            requested_posture: Some(ChromePosture::Pinned),
            from_repo_config: false,
            pin_reasons: 0,
            auto_hc: false,
            reduced_motion: false,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        },
    );

    push_vec(
        &mut out,
        "repo_config_pinned_rejected",
        ChromePolicyInput {
            surface: ChromePolicySurface::Desktop,
            requested_posture: Some(ChromePosture::Pinned),
            from_repo_config: true,
            pin_reasons: 0,
            auto_hc: false,
            reduced_motion: false,
            accesskit_active: false,
            tabs_auto_hide: Some(false),
            status_bar_auto_hide: Some(false),
        },
    );

    push_vec(
        &mut out,
        "zone0_safety_capsule_pierces_canvas",
        ChromePolicyInput {
            surface: ChromePolicySurface::Tui,
            requested_posture: Some(ChromePosture::Canvas),
            from_repo_config: false,
            pin_reasons: Zone0PinReason::SafetyCapsulePending.bit(),
            auto_hc: false,
            reduced_motion: false,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        },
    );

    push_vec(
        &mut out,
        "accessibility_floor_restores_hairlines_zero_motion",
        ChromePolicyInput {
            surface: ChromePolicySurface::Web,
            requested_posture: Some(ChromePosture::Canvas),
            from_repo_config: false,
            pin_reasons: 0,
            auto_hc: true,
            reduced_motion: true,
            accesskit_active: true,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        },
    );

    push_vec(
        &mut out,
        "tv_kiosk_locks_against_user_pinned_and_repo",
        ChromePolicyInput {
            surface: ChromePolicySurface::TvKiosk,
            requested_posture: Some(ChromePosture::Pinned),
            from_repo_config: true,
            pin_reasons: Zone0PinReason::OfflineError.bit(),
            auto_hc: false,
            reduced_motion: false,
            accesskit_active: false,
            tabs_auto_hide: Some(false),
            status_bar_auto_hide: Some(false),
        },
    );

    out
}

/// Structured appearance resolution telemetry event emitted across surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppearanceResolvedEvent {
    pub surface: String,
    pub requested_theme_slug: String,
    pub effective_theme_slug: String,
    pub theme_catalog: String,
    pub theme_source: String,
    pub fallback_reason: Option<String>,
    pub cvd_safe: bool,
    pub requested_density: UiDensity,
    pub effective_density: UiDensity,
    pub density_clamp_reason: Option<DensityClampReason>,
    pub effective_fidelity_profile: srx_proto::FidelityProfile,
    pub shell_mode: String,
}

/// Bounded density transition record exported via `SrxCapRing` without `1/s` rate-limit loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DensityTransitionRecord {
    pub from: UiDensity,
    pub to: UiDensity,
    pub source: DensitySource,
    pub clamp_reason: Option<DensityClampReason>,
    pub timestamp_sec: u64,
    pub frame_repaint_count: u8,
}

/// Emits the deterministic canonical YAML golden vectors for cross-repo density parity.
#[must_use]
pub fn canonical_density_vectors_yaml() -> String {
    let mut out = String::new();
    out.push_str("schema_version: 1\n");
    out.push_str(&format!("unit_px: {DENSITY_UNIT_PX}\n"));
    out.push_str("safety_capsule_min_density: normal\n");
    out.push_str("touch_floors:\n");
    out.push_str("  ios_pt: 44\n");
    out.push_str("  android_dp: 48\n");
    out.push_str("  tv_pt: 64\n");
    out.push_str("presets:\n");
    for d in UiDensity::ALL {
        let m = density_metrics(d);
        out.push_str(&format!("  {}:\n", d.as_str()));
        out.push_str(&format!("    wire_u8: {}\n", d.to_u8()));
        out.push_str(&format!("    scale_bps: {}\n", m.scale_bps));
        out.push_str(&format!("    card_pad_px: {}\n", m.card_pad_px));
        out.push_str(&format!("    section_gap_px: {}\n", m.section_gap_px));
        out.push_str(&format!("    item_gap_px: {}\n", m.item_gap_px));
        out.push_str(&format!("    row_px: {}\n", m.row_px));
        out.push_str(&format!("    row_py: {}\n", m.row_py));
        out.push_str(&format!("    tab_h_px: {}\n", m.tab_h_px));
        out.push_str(&format!("    row_h_px: {}\n", m.row_h_px));
        out.push_str(&format!("    capsule_pad_px: {}\n", m.capsule_pad_px));
        out.push_str(&format!("    capsule_gap_px: {}\n", m.capsule_gap_px));
        let p = pill_padding_metrics(d);
        out.push_str("    pill_padding:\n");
        out.push_str(&format!("      badge_px: {}\n", p.badge_px));
        out.push_str(&format!("      badge_py: {}\n", p.badge_py));
        out.push_str(&format!("      chip_px: {}\n", p.chip_px));
        out.push_str(&format!("      chip_py: {}\n", p.chip_py));
        out.push_str(&format!("      btn_px: {}\n", p.btn_px));
        out.push_str(&format!("      btn_py: {}\n", p.btn_py));
        out.push_str(&format!("      hero_btn_px: {}\n", p.hero_btn_px));
        out.push_str(&format!("      hero_btn_py: {}\n", p.hero_btn_py));
        out.push_str(&format!("      btn_gap_px: {}\n", p.btn_gap_px));
        out.push_str(&format!("      tab_gap_px: {}\n", p.tab_gap_px));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_align_to_unit_and_preserve_capsule_floor() {
        let c = density_metrics(UiDensity::Compact);
        let n = density_metrics(UiDensity::Normal);
        let f = density_metrics(UiDensity::Comfortable);
        assert_eq!(c.unit_px, DENSITY_UNIT_PX);
        assert_eq!(n.unit_px, DENSITY_UNIT_PX);
        assert_eq!(f.unit_px, DENSITY_UNIT_PX);
        assert_eq!(c.scale_bps, 6_250);
        assert_eq!(n.scale_bps, 10_000);
        assert_eq!(f.scale_bps, 15_000);
        assert!(c.card_pad_px < n.card_pad_px && n.card_pad_px < f.card_pad_px);
        assert!(c.section_gap_px < n.section_gap_px && n.section_gap_px < f.section_gap_px);
        assert!(c.item_gap_px < n.item_gap_px && n.item_gap_px < f.item_gap_px);
        assert!(c.row_h_px < n.row_h_px && n.row_h_px < f.row_h_px);
        // Zone-0 SafetyCapsule stays clamped >= Normal.
        assert_eq!(c.capsule_pad_px, n.capsule_pad_px);
        assert_eq!(c.capsule_gap_px, n.capsule_gap_px);
        assert!(f.capsule_pad_px >= n.capsule_pad_px);
        assert!(f.capsule_gap_px >= n.capsule_gap_px);
    }

    #[test]
    fn touch_target_floors_enforced_across_breakpoints() {
        assert_eq!(
            effective_touch_target_pt(UiDensity::Compact, BreakpointClass::Compact),
            44
        );
        assert_eq!(
            effective_touch_target_android_dp(UiDensity::Compact, BreakpointClass::Compact),
            48
        );
        assert_eq!(
            effective_touch_target_pt(UiDensity::Comfortable, BreakpointClass::Compact),
            48
        );
        assert_eq!(
            effective_touch_target_android_dp(UiDensity::Comfortable, BreakpointClass::Compact),
            48
        );
        assert_eq!(
            effective_touch_target_pt(UiDensity::Compact, BreakpointClass::Expanded),
            28
        );
        assert_eq!(
            effective_touch_target_pt(UiDensity::Compact, BreakpointClass::TenFoot),
            64
        );
        assert_eq!(
            effective_touch_target_android_dp(UiDensity::Normal, BreakpointClass::TenFoot),
            64
        );
    }

    #[test]
    fn resolution_precedence_locks_tv_kiosk_over_org_mdm_and_cli() {
        let tv = resolve_effective_density(
            UiDensity::Compact,
            DensitySource::Cli,
            true,
            Some(UiDensity::Compact),
        );
        assert_eq!(tv.effective, UiDensity::Comfortable);
        assert_eq!(tv.source, DensitySource::TvKioskLock);
        assert_eq!(tv.clamp_reason, Some(DensityClampReason::TvKioskLocked));

        let tv_same = resolve_effective_density(
            UiDensity::Comfortable,
            DensitySource::UserGlobal,
            true,
            None,
        );
        assert_eq!(tv_same.effective, UiDensity::Comfortable);
        assert_eq!(tv_same.clamp_reason, None);

        let mdm = resolve_effective_density(
            UiDensity::Comfortable,
            DensitySource::Cli,
            false,
            Some(UiDensity::Compact),
        );
        assert_eq!(mdm.effective, UiDensity::Compact);
        assert_eq!(mdm.source, DensitySource::OrgMdm);
        assert_eq!(mdm.clamp_reason, Some(DensityClampReason::OrgMdmLocked));

        let user =
            resolve_effective_density(UiDensity::Normal, DensitySource::UserGlobal, false, None);
        assert_eq!(user.effective, UiDensity::Normal);
        assert_eq!(user.source, DensitySource::UserGlobal);
        assert_eq!(user.clamp_reason, None);
    }

    #[test]
    fn tui_density_clamps_narrow_and_mini_viewports() {
        let narrow_80x24 = effective_tui_density(UiDensity::Comfortable, 80, 24, false);
        assert_eq!(narrow_80x24.effective, UiDensity::Compact);
        assert_eq!(
            narrow_80x24.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );
        assert_eq!(narrow_80x24.pane_gap_cells, 0);
        assert!(narrow_80x24.compact_chrome);

        let narrow_100x28 = effective_tui_density(UiDensity::Normal, 100, 28, false);
        assert_eq!(narrow_100x28.effective, UiDensity::Compact);
        assert_eq!(
            narrow_100x28.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );

        let mid_100x32 = effective_tui_density(UiDensity::Comfortable, 100, 32, false);
        assert_eq!(mid_100x32.effective, UiDensity::Normal);
        assert_eq!(
            mid_100x32.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );
        assert_eq!(mid_100x32.pane_gap_cells, 1);

        let wide_120x40 = effective_tui_density(UiDensity::Comfortable, 120, 40, false);
        assert_eq!(wide_120x40.effective, UiDensity::Comfortable);
        assert_eq!(wide_120x40.clamp_reason, None);
        assert_eq!(wide_120x40.pane_gap_cells, 2);
        assert_eq!(wide_120x40.pad_x_cells, 2);
        assert_eq!(wide_120x40.pad_y_cells, 1);
        assert!(!wide_120x40.compact_chrome);

        let mini = effective_tui_density(UiDensity::Comfortable, 160, 50, true);
        assert_eq!(mini.effective, UiDensity::Compact);
        assert_eq!(
            mini.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );
    }

    #[test]
    fn tui_density_single_column_preserves_normal_at_80x24() {
        let single_normal =
            effective_tui_density_for_layout(UiDensity::Normal, 80, 24, false, true);
        assert_eq!(single_normal.effective, UiDensity::Normal);
        assert_eq!(single_normal.clamp_reason, None);
        assert!(!single_normal.compact_chrome);

        let single_comfy =
            effective_tui_density_for_layout(UiDensity::Comfortable, 80, 24, false, true);
        assert_eq!(single_comfy.effective, UiDensity::Normal);
        assert_eq!(
            single_comfy.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );

        let single_too_small =
            effective_tui_density_for_layout(UiDensity::Normal, 79, 24, false, true);
        assert_eq!(single_too_small.effective, UiDensity::Compact);
        assert_eq!(
            single_too_small.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );

        let single_mini = effective_tui_density_for_layout(UiDensity::Normal, 120, 40, true, true);
        assert_eq!(single_mini.effective, UiDensity::Compact);
        assert_eq!(
            single_mini.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );

        let multi_80x24 = effective_tui_density_for_layout(UiDensity::Normal, 80, 24, false, false);
        assert_eq!(multi_80x24.effective, UiDensity::Compact);
        assert_eq!(
            multi_80x24.clamp_reason,
            Some(DensityClampReason::TerminalTooNarrow)
        );
    }

    #[test]
    fn minimal_shell_state_and_appearance_event_round_trip() {
        let mut shell = MinimalShellState::default();
        assert!(!shell.left_rail_open);
        assert!(!shell.inspector_open);
        assert!(!shell.terminal_drawer_open);
        assert!(!shell.diff_drawer_open);
        assert_eq!(shell.fidelity, srx_proto::FidelityProfile::Balanced);
        assert_eq!(shell.density, UiDensity::Normal);
        assert_eq!(shell.turn_count, 0);
        assert!(shell.show_turn0_starter_chips());

        shell.open_drawer_for_intent(ShellDrawerIntent::LeftRail);
        assert!(shell.left_rail_open);
        shell.open_drawer_for_intent(ShellDrawerIntent::Inspector);
        assert!(shell.inspector_open);
        shell.open_drawer_for_intent(ShellDrawerIntent::Terminal);
        assert!(shell.terminal_drawer_open);
        shell.open_drawer_for_intent(ShellDrawerIntent::Diff);
        assert!(shell.diff_drawer_open);

        shell.record_turn();
        assert_eq!(shell.turn_count, 1);
        assert!(!shell.show_turn0_starter_chips());

        let event = AppearanceResolvedEvent {
            surface: "tui".to_owned(),
            requested_theme_slug: "sharbh-dark".to_owned(),
            effective_theme_slug: "sharbh-dark".to_owned(),
            theme_catalog: "core".to_owned(),
            theme_source: "default".to_owned(),
            fallback_reason: None,
            cvd_safe: false,
            requested_density: UiDensity::Normal,
            effective_density: UiDensity::Normal,
            density_clamp_reason: None,
            effective_fidelity_profile: srx_proto::FidelityProfile::Flat,
            shell_mode: "minimal".to_owned(),
        };
        let encoded = serde_json::to_string(&event);
        assert!(encoded.is_ok());
        if let Ok(json) = encoded {
            let decoded: Result<AppearanceResolvedEvent, _> = serde_json::from_str(&json);
            assert_eq!(decoded.ok().as_ref(), Some(&event));
        }
    }

    #[test]
    fn canonical_surface_defaults_align_all_six_surfaces() {
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.theme_slug, "sharbh-dark");
        assert_eq!(
            CANONICAL_SURFACE_DEFAULTS.theme_mode,
            ThemePolarityMode::System
        );
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.density, UiDensity::Normal);
        const { assert!(CANONICAL_SURFACE_DEFAULTS.morph_auto) };
        assert_eq!(
            CANONICAL_SURFACE_DEFAULTS.fidelity,
            FidelityProfile::Balanced
        );
        assert_eq!(
            CANONICAL_SURFACE_DEFAULTS.chrome_posture,
            ChromePosture::Canvas
        );
        assert_eq!(
            CANONICAL_SURFACE_DEFAULTS.workspace_mode,
            crate::WorkspaceMode::ThreadFirst
        );
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.card_radius_px, 12);
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.control_radius_px, 10);
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.inner_radius_px, 7);
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.badge_radius_px, 6);
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.pill_radius_px, 999);
        assert_eq!(
            CANONICAL_SURFACE_DEFAULTS.inner_radius_px
                + CANONICAL_SURFACE_DEFAULTS.segmented_inset_px,
            CANONICAL_SURFACE_DEFAULTS.control_radius_px
        );
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.control_min_height_px, 34);
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.touch_min_target_px, 44);
        assert_eq!(CANONICAL_SURFACE_DEFAULTS.tv_min_target_px, 64);
    }

    #[test]
    fn pill_metrics_polarity_and_radii_follow_canonical_contract() {
        assert_eq!(ThemePolarityMode::default(), ThemePolarityMode::System);
        assert_eq!(ThemePolarityMode::System.as_str(), "system");
        assert_eq!(ThemePolarityMode::Light.as_str(), "light");
        assert_eq!(ThemePolarityMode::Dark.as_str(), "dark");
        assert_eq!(ThemePolarityMode::System.cycle(), ThemePolarityMode::Light);
        assert_eq!(ThemePolarityMode::Light.cycle(), ThemePolarityMode::Dark);
        assert_eq!(ThemePolarityMode::Dark.cycle(), ThemePolarityMode::System);
        assert!(ThemePolarityMode::System.resolve_prefers_light(true));
        assert!(!ThemePolarityMode::System.resolve_prefers_light(false));
        assert!(ThemePolarityMode::Light.resolve_prefers_light(false));
        assert!(!ThemePolarityMode::Dark.resolve_prefers_light(true));
        assert_eq!(
            resolve_sharbh_theme_slug(ThemePolarityMode::System, true),
            "sharbh-light"
        );
        assert_eq!(
            resolve_sharbh_theme_slug(ThemePolarityMode::System, false),
            "sharbh-dark"
        );

        assert_eq!(
            detect_terminal_prefers_dark_from_colorfgbg(Some("0;15")),
            Some(false)
        );
        assert_eq!(
            detect_terminal_prefers_dark_from_colorfgbg(Some("0;7")),
            Some(false)
        );
        assert_eq!(
            detect_terminal_prefers_dark_from_colorfgbg(Some("15;0")),
            Some(true)
        );
        assert_eq!(
            detect_terminal_prefers_dark_from_colorfgbg(Some("7;0")),
            Some(true)
        );
        assert_eq!(
            detect_terminal_prefers_dark_from_colorfgbg(Some("15;default;0")),
            Some(true)
        );
        assert_eq!(detect_terminal_prefers_dark_from_colorfgbg(None), None);
        assert_eq!(detect_terminal_prefers_dark_from_colorfgbg(Some("")), None);
        assert_eq!(
            detect_terminal_prefers_dark_from_colorfgbg(Some("bad")),
            None
        );

        assert_eq!(morph_pill_radius_px(FidelityProfile::Plain), 0);
        assert_eq!(morph_pill_radius_px(FidelityProfile::Solid), 4);
        for profile in [
            FidelityProfile::Flat,
            FidelityProfile::Balanced,
            FidelityProfile::Layered,
            FidelityProfile::Optical,
        ] {
            assert_eq!(morph_pill_radius_px(profile), 999);
        }

        let c = pill_padding_metrics(UiDensity::Compact);
        let n = pill_padding_metrics(UiDensity::Normal);
        let f = pill_padding_metrics(UiDensity::Comfortable);
        assert!(c.badge_px < n.badge_px && n.badge_px < f.badge_px);
        assert!(c.badge_py < n.badge_py && n.badge_py < f.badge_py);
        assert!(c.chip_px < n.chip_px && n.chip_px < f.chip_px);
        assert!(c.chip_py < n.chip_py && n.chip_py < f.chip_py);
        assert!(c.btn_px < n.btn_px && n.btn_px < f.btn_px);
        assert!(c.btn_py < n.btn_py && n.btn_py < f.btn_py);
        assert!(c.hero_btn_px < n.hero_btn_px && n.hero_btn_px < f.hero_btn_px);
        assert!(c.hero_btn_py < n.hero_btn_py && n.hero_btn_py < f.hero_btn_py);
        assert!(c.btn_gap_px < n.btn_gap_px && n.btn_gap_px < f.btn_gap_px);
        assert!(c.tab_gap_px < n.tab_gap_px && n.tab_gap_px < f.tab_gap_px);
    }

    #[test]
    fn canonical_yaml_vectors_are_deterministic_and_complete() {
        let yaml = canonical_density_vectors_yaml();
        assert_eq!(yaml, canonical_density_vectors_yaml());
        assert!(yaml.contains("schema_version: 1\n"));
        assert!(yaml.contains("unit_px: 4\n"));
        assert!(yaml.contains("safety_capsule_min_density: normal\n"));
        assert!(yaml.contains("ios_pt: 44\n"));
        assert!(yaml.contains("android_dp: 48\n"));
        assert!(yaml.contains("tv_pt: 64\n"));
        assert!(yaml.contains("  compact:\n    wire_u8: 0\n    scale_bps: 6250\n"));
        assert!(yaml.contains("  normal:\n    wire_u8: 1\n    scale_bps: 10000\n"));
        assert!(yaml.contains("  comfortable:\n    wire_u8: 2\n    scale_bps: 15000\n"));
    }

    #[test]
    fn morph_radii_follow_concentric_scale() {
        assert_eq!(morph_card_radius_px(FidelityProfile::Plain), 0);
        assert_eq!(morph_control_radius_px(FidelityProfile::Plain), 0);
        assert_eq!(morph_inner_radius_px(FidelityProfile::Plain), 0);
        assert_eq!(morph_badge_radius_px(FidelityProfile::Plain), 0);

        assert_eq!(morph_card_radius_px(FidelityProfile::Flat), 8);
        assert_eq!(morph_control_radius_px(FidelityProfile::Flat), 8);
        assert_eq!(morph_inner_radius_px(FidelityProfile::Flat), 5);
        assert_eq!(morph_badge_radius_px(FidelityProfile::Flat), 4);

        assert_eq!(morph_card_radius_px(FidelityProfile::Balanced), 12);
        assert_eq!(morph_control_radius_px(FidelityProfile::Balanced), 10);
        assert_eq!(morph_inner_radius_px(FidelityProfile::Balanced), 7);
        assert_eq!(morph_badge_radius_px(FidelityProfile::Balanced), 6);

        assert_eq!(morph_card_radius_px(FidelityProfile::Layered), 14);
        assert_eq!(morph_card_radius_px(FidelityProfile::Optical), 14);

        for profile in [
            FidelityProfile::Flat,
            FidelityProfile::Balanced,
            FidelityProfile::Layered,
            FidelityProfile::Optical,
        ] {
            assert_eq!(
                morph_inner_radius_px(profile) + 3,
                morph_control_radius_px(profile)
            );
        }
    }

    #[test]
    fn resolve_window_controls_enforces_cross_os_stage4_rules() {
        let base = WindowControlsInput {
            platform: WindowChromePlatform::MacOs,
            decorations: WindowDecorationMode::Server,
            is_fullscreen: false,
            kiosk_tv: false,
            caption_zone_hovered: false,
            win_slate_mode: false,
            high_contrast: false,
            chrome_pinned_or_revealed: false,
        };

        // Kiosk disables all caption controls and anchors.
        let kiosk = resolve_window_controls(WindowControlsInput {
            kiosk_tv: true,
            ..base
        });
        assert!(!kiosk.reserve_macos_traffic_lights);
        assert!(!kiosk.show_macos_fullscreen_reveal_anchor);
        assert!(!kiosk.show_min_button && !kiosk.show_max_button && !kiosk.show_close_button);

        // macOS auto-hides traffic lights and fullscreen anchor at rest; hover/pinned/HC wake them.
        let mac_win_rest = resolve_window_controls(base);
        assert!(!mac_win_rest.reserve_macos_traffic_lights);
        assert!(!mac_win_rest.show_macos_fullscreen_reveal_anchor);
        assert!(!mac_win_rest.show_max_button);
        let mac_fs_rest = resolve_window_controls(WindowControlsInput {
            is_fullscreen: true,
            ..base
        });
        assert!(!mac_fs_rest.reserve_macos_traffic_lights);
        assert!(!mac_fs_rest.show_macos_fullscreen_reveal_anchor);
        for woken in [
            WindowControlsInput {
                caption_zone_hovered: true,
                ..base
            },
            WindowControlsInput {
                chrome_pinned_or_revealed: true,
                ..base
            },
            WindowControlsInput {
                high_contrast: true,
                ..base
            },
        ] {
            let mac_win = resolve_window_controls(woken);
            assert!(mac_win.reserve_macos_traffic_lights);
            assert!(!mac_win.show_macos_fullscreen_reveal_anchor);
            let mac_fs = resolve_window_controls(WindowControlsInput {
                is_fullscreen: true,
                ..woken
            });
            assert!(!mac_fs.reserve_macos_traffic_lights);
            assert!(mac_fs.show_macos_fullscreen_reveal_anchor);
        }

        // Windows auto-hides Min/Max/Close at rest in Canvas; hover/slate/HC/pinned wake all.
        let win_rest = resolve_window_controls(WindowControlsInput {
            platform: WindowChromePlatform::Windows,
            ..base
        });
        assert!(!win_rest.show_min_button && !win_rest.show_max_button);
        assert!(!win_rest.show_close_button);
        assert!(win_rest.windows_zero_ms_caption_wake && !win_rest.windows_resting_low_chroma_max);

        // Hover, slate mode, high contrast, or pinned chrome wake Min/Max/Close immediately.
        for woken in [
            WindowControlsInput {
                platform: WindowChromePlatform::Windows,
                caption_zone_hovered: true,
                ..base
            },
            WindowControlsInput {
                platform: WindowChromePlatform::Windows,
                win_slate_mode: true,
                ..base
            },
            WindowControlsInput {
                platform: WindowChromePlatform::Windows,
                high_contrast: true,
                ..base
            },
            WindowControlsInput {
                platform: WindowChromePlatform::Windows,
                chrome_pinned_or_revealed: true,
                ..base
            },
        ] {
            let res = resolve_window_controls(woken);
            assert!(res.show_min_button && res.show_max_button && res.show_close_button);
            assert!(!res.windows_resting_low_chroma_max);
        }

        // Linux Server (tiling WM) stays hidden even when hovered/pinned.
        for input in [
            WindowControlsInput {
                platform: WindowChromePlatform::Linux,
                decorations: WindowDecorationMode::Server,
                ..base
            },
            WindowControlsInput {
                platform: WindowChromePlatform::Linux,
                decorations: WindowDecorationMode::Server,
                caption_zone_hovered: true,
                chrome_pinned_or_revealed: true,
                ..base
            },
        ] {
            let linux_server = resolve_window_controls(input);
            assert!(!linux_server.show_min_button && !linux_server.show_max_button);
            assert!(!linux_server.show_close_button);
        }

        // Linux CSD auto-hides at rest and wakes on hover/pinned/HC.
        let linux_client_rest = resolve_window_controls(WindowControlsInput {
            platform: WindowChromePlatform::Linux,
            decorations: WindowDecorationMode::Client,
            ..base
        });
        assert!(!linux_client_rest.show_min_button && !linux_client_rest.show_max_button);
        assert!(!linux_client_rest.show_close_button);

        for woken in [
            WindowControlsInput {
                platform: WindowChromePlatform::Linux,
                decorations: WindowDecorationMode::Client,
                caption_zone_hovered: true,
                ..base
            },
            WindowControlsInput {
                platform: WindowChromePlatform::Linux,
                decorations: WindowDecorationMode::Client,
                chrome_pinned_or_revealed: true,
                ..base
            },
            WindowControlsInput {
                platform: WindowChromePlatform::Linux,
                decorations: WindowDecorationMode::Client,
                high_contrast: true,
                ..base
            },
        ] {
            let linux_client = resolve_window_controls(woken);
            assert!(linux_client.show_min_button && linux_client.show_max_button);
            assert!(linux_client.show_close_button);
        }

        // Other hides all controls.
        let other = resolve_window_controls(WindowControlsInput {
            platform: WindowChromePlatform::Other,
            ..base
        });
        assert!(!other.show_min_button && !other.show_max_button && !other.show_close_button);
    }
}
