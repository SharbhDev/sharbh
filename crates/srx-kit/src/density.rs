//! Orthogonal 3-mode UI spacing density (`Compact`, `Normal`, `Comfortable`).
//!
//! Controls layout spacing tokens on the `4 px` base grid without altering font sizes.
//! Independent of `WorkspaceMode` (`ThreadFirst` / `IdeFull`) and `FidelityProfile` (`F0`–`F4`).

use crate::breakpoints::BreakpointClass;
use serde::{Deserialize, Serialize};
pub use srx_proto::UiDensity;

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

/// Minimum terminal columns for the 5-pane `Full` TUI layout; narrower terminals use mini mode.
pub const TUI_FULL_MIN_COLS: u16 = 100;

/// Minimum terminal rows for the 5-pane `Full` TUI layout; shorter terminals use mini mode.
pub const TUI_FULL_MIN_ROWS: u16 = 28;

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

/// Pure-data minimal shell visibility and appearance state (`F2 Flat`, `Normal` density).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalShellState {
    pub left_rail_open: bool,
    pub inspector_open: bool,
    pub terminal_drawer_open: bool,
    pub diff_drawer_open: bool,
    pub fidelity: srx_proto::FidelityProfile,
    pub density: UiDensity,
    pub turn_count: u64,
}

impl Default for MinimalShellState {
    fn default() -> Self {
        Self::new()
    }
}

impl MinimalShellState {
    /// Creates the default minimal shell state with all drawers closed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            left_rail_open: false,
            inspector_open: false,
            terminal_drawer_open: false,
            diff_drawer_open: false,
            fidelity: srx_proto::FidelityProfile::Flat,
            density: UiDensity::Normal,
            turn_count: 0,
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
        assert_eq!(shell.fidelity, srx_proto::FidelityProfile::Flat);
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
}
