//! Design Mode overlay state (`A`, `G`, and `D` modes, `FF-098`).

use crate::error::DesignError;
use serde::{Deserialize, Serialize};
use srx_webview::{ElementRef, parse_element_handle_index};
use std::collections::BTreeSet;

/// Maximum alignment guides emitted for one target rectangle.
pub const MAX_ALIGNMENT_GUIDES: usize = 64;

/// Maximum sibling boxes evaluated during alignment guide calculation.
pub const MAX_ALIGNMENT_SIBLINGS: usize = 4_096;

/// Maximum column count permitted in a layout grid overlay.
pub const MAX_GRID_COLUMNS: u16 = 64;

const MAX_ELEMENT_ROLE_BYTES: usize = 64;
const MAX_ELEMENT_NAME_BYTES: usize = 512;

fn has_unsafe_overlay_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'
                    | '\u{1160}'
                    | '\u{17B4}'
                    | '\u{17B5}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    })
}

/// Keyboard-accessible Design Mode overlay layers (`specs/surfaces.md` Section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OverlayMode {
    /// Alignment guides (`A`).
    Alignment,
    /// Layout grid (`G`).
    Grid,
    /// Dimension and spacing inspector (`D`).
    Dimensions,
}

impl OverlayMode {
    /// Maps an `A`, `G`, or `D` shortcut key (case-insensitive) to an overlay mode.
    pub fn from_shortcut_key(key: char) -> Option<Self> {
        match key.to_ascii_uppercase() {
            'A' => Some(Self::Alignment),
            'G' => Some(Self::Grid),
            'D' => Some(Self::Dimensions),
            _ => None,
        }
    }

    /// Returns the uppercase keyboard shortcut for this overlay mode.
    pub const fn shortcut_key(self) -> char {
        match self {
            Self::Alignment => 'A',
            Self::Grid => 'G',
            Self::Dimensions => 'D',
        }
    }
}

/// Finite, non-negative axis-aligned rectangle in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl BoxRect {
    /// Validates finite coordinates and non-negative dimensions.
    pub fn validate(&self) -> Result<(), DesignError> {
        if !self.x.is_finite()
            || !self.y.is_finite()
            || !self.width.is_finite()
            || !self.height.is_finite()
            || self.width < 0.0
            || self.height < 0.0
            || !(self.x + self.width).is_finite()
            || !(self.y + self.height).is_finite()
        {
            return Err(DesignError::InvalidOverlayConfig(
                "box rect must have finite coordinates and non-negative dimensions".to_owned(),
            ));
        }
        Ok(())
    }

    fn center_x(&self) -> f64 {
        self.x + self.width / 2.0
    }

    fn right(&self) -> f64 {
        self.x + self.width
    }

    fn middle_y(&self) -> f64 {
        self.y + self.height / 2.0
    }

    fn bottom(&self) -> f64 {
        self.y + self.height
    }
}

/// Four-sided CSS box spacing in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxSpacing {
    pub top: f64,
    pub right: f64,
    pub bottom: f64,
    pub left: f64,
}

impl BoxSpacing {
    /// Validates that every spacing side is finite.
    pub fn validate(&self) -> Result<(), DesignError> {
        if !self.top.is_finite()
            || !self.right.is_finite()
            || !self.bottom.is_finite()
            || !self.left.is_finite()
            || !(self.left + self.right).is_finite()
            || !(self.top + self.bottom).is_finite()
        {
            return Err(DesignError::InvalidOverlayConfig(
                "box spacing values must be finite".to_owned(),
            ));
        }
        Ok(())
    }

    fn horizontal(self) -> f64 {
        self.left + self.right
    }

    fn vertical(self) -> f64 {
        self.top + self.bottom
    }
}

/// Grid overlay configuration for `OverlayMode::Grid`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayGridConfig {
    pub columns: u16,
    pub gutter_px: f64,
    pub margin_px: f64,
    pub baseline_px: f64,
}

impl Default for OverlayGridConfig {
    fn default() -> Self {
        Self {
            columns: 12,
            gutter_px: 16.0,
            margin_px: 24.0,
            baseline_px: 8.0,
        }
    }
}

impl OverlayGridConfig {
    /// Validates bounded column count and non-negative finite grid metrics.
    pub fn validate(&self) -> Result<(), DesignError> {
        if self.columns == 0 || self.columns > MAX_GRID_COLUMNS {
            return Err(DesignError::InvalidOverlayConfig(format!(
                "grid columns must be within 1..={MAX_GRID_COLUMNS}"
            )));
        }
        if !self.gutter_px.is_finite()
            || !self.margin_px.is_finite()
            || !self.baseline_px.is_finite()
            || self.gutter_px < 0.0
            || self.margin_px < 0.0
            || self.baseline_px <= 0.0
        {
            return Err(DesignError::InvalidOverlayConfig(
                "grid spacing must be finite with gutter/margin >= 0 and baseline > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Orientation of an alignment guide line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuideAxis {
    Horizontal,
    Vertical,
}

/// Single snapped alignment guide between a selected element and a sibling box.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlignmentGuide {
    pub axis: GuideAxis,
    pub position_px: f64,
    pub delta_px: f64,
    pub sibling_index: usize,
    pub label: &'static str,
}

/// Computed box-model readout emitted when `OverlayMode::Dimensions` is active.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DimensionReadout {
    pub content: BoxRect,
    pub padding: BoxSpacing,
    pub margin: BoxSpacing,
    pub outer_width: f64,
    pub outer_height: f64,
}

/// Zero-idle-RSS state machine governing Design Mode overlays and active `@eN` selection.
#[derive(Debug, Clone, Default)]
pub struct DesignOverlayState {
    enabled: bool,
    active_modes: BTreeSet<OverlayMode>,
    grid: OverlayGridConfig,
    selected_ref: Option<ElementRef>,
}

impl DesignOverlayState {
    /// Creates a disabled Design Mode state with zero active overlays.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether Design Mode is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enables or disables Design Mode. Disabling clears active modes and selection.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.active_modes.clear();
            self.selected_ref = None;
        }
    }

    /// Toggles `mode` and auto-enables Design Mode when turning the mode on.
    /// Returns the new active state for `mode`.
    pub fn toggle_mode(&mut self, mode: OverlayMode) -> bool {
        if self.active_modes.contains(&mode) {
            self.active_modes.remove(&mode);
            false
        } else {
            self.enabled = true;
            self.active_modes.insert(mode);
            true
        }
    }

    /// Dispatches an `A`, `G`, or `D` keyboard shortcut and returns the toggled mode if matched.
    pub fn handle_shortcut_key(&mut self, key: char) -> Option<OverlayMode> {
        let mode = OverlayMode::from_shortcut_key(key)?;
        let _ = self.toggle_mode(mode);
        Some(mode)
    }

    /// Returns whether `mode` is currently active.
    pub fn is_mode_active(&self, mode: OverlayMode) -> bool {
        self.enabled && self.active_modes.contains(&mode)
    }

    /// Returns the set of active overlay modes.
    pub fn active_modes(&self) -> &BTreeSet<OverlayMode> {
        &self.active_modes
    }

    /// Returns the active layout grid configuration.
    pub fn grid_config(&self) -> &OverlayGridConfig {
        &self.grid
    }

    /// Updates and validates the layout grid configuration.
    pub fn set_grid_config(&mut self, config: OverlayGridConfig) -> Result<(), DesignError> {
        config.validate()?;
        self.grid = config;
        Ok(())
    }

    /// Selects a validated `@eN` reference if its `frame_epoch` matches `live_frame_epoch`.
    pub fn select_element(
        &mut self,
        elem: ElementRef,
        live_frame_epoch: u64,
    ) -> Result<(), DesignError> {
        let _ = parse_element_handle_index(&elem.handle)
            .map_err(|e| DesignError::InvalidElementHandle(e.to_string()))?;
        if elem.role.is_empty()
            || elem.role.len() > MAX_ELEMENT_ROLE_BYTES
            || elem.role.trim() != elem.role
            || has_unsafe_overlay_chars(&elem.role)
            || elem.accessible_name.len() > MAX_ELEMENT_NAME_BYTES
            || has_unsafe_overlay_chars(&elem.accessible_name)
        {
            return Err(DesignError::InvalidOverlayConfig(
                "element role or accessible_name contains invalid characters or exceeds limit"
                    .to_owned(),
            ));
        }
        if elem.frame_epoch != live_frame_epoch {
            return Err(DesignError::StaleElementEpoch {
                expected: live_frame_epoch,
                got: elem.frame_epoch,
            });
        }
        self.enabled = true;
        self.selected_ref = Some(elem);
        Ok(())
    }

    /// Returns the currently selected `@eN` reference, if any.
    pub fn selected_element(&self) -> Option<&ElementRef> {
        self.selected_ref.as_ref()
    }

    /// Clears the current element selection without disabling active overlay modes.
    pub fn clear_selection(&mut self) {
        self.selected_ref = None;
    }

    /// Resets Design Mode back to its disabled zero-overhead default.
    pub fn reset(&mut self) {
        self.enabled = false;
        self.active_modes.clear();
        self.selected_ref = None;
    }

    /// Computes bounded alignment guides when `OverlayMode::Alignment` is active.
    pub fn compute_alignment_guides(
        &self,
        target: &BoxRect,
        siblings: &[BoxRect],
        snap_tolerance_px: f64,
    ) -> Result<Vec<AlignmentGuide>, DesignError> {
        if !snap_tolerance_px.is_finite() || snap_tolerance_px < 0.0 {
            return Err(DesignError::InvalidOverlayConfig(
                "snap_tolerance_px must be finite and non-negative".to_owned(),
            ));
        }
        if siblings.len() > MAX_ALIGNMENT_SIBLINGS {
            return Err(DesignError::InvalidOverlayConfig(format!(
                "sibling count {} exceeds limit {MAX_ALIGNMENT_SIBLINGS}",
                siblings.len()
            )));
        }
        target.validate()?;
        for sib in siblings {
            sib.validate()?;
        }
        if !self.is_mode_active(OverlayMode::Alignment) {
            return Ok(Vec::new());
        }

        let target_x = [
            ("left", target.x),
            ("center-x", target.center_x()),
            ("right", target.right()),
        ];
        let target_y = [
            ("top", target.y),
            ("middle-y", target.middle_y()),
            ("bottom", target.bottom()),
        ];

        let mut guides = Vec::new();
        for (idx, sib) in siblings.iter().enumerate() {
            let sib_x = [sib.x, sib.center_x(), sib.right()];
            let sib_y = [sib.y, sib.middle_y(), sib.bottom()];

            for (label, tx) in target_x {
                for sx in sib_x {
                    let delta = (tx - sx).abs();
                    if delta.is_finite() && delta <= snap_tolerance_px {
                        guides.push(AlignmentGuide {
                            axis: GuideAxis::Vertical,
                            position_px: sx,
                            delta_px: delta,
                            sibling_index: idx,
                            label,
                        });
                        if guides.len() >= MAX_ALIGNMENT_GUIDES {
                            return Ok(guides);
                        }
                    }
                }
            }
            for (label, ty) in target_y {
                for sy in sib_y {
                    let delta = (ty - sy).abs();
                    if delta.is_finite() && delta <= snap_tolerance_px {
                        guides.push(AlignmentGuide {
                            axis: GuideAxis::Horizontal,
                            position_px: sy,
                            delta_px: delta,
                            sibling_index: idx,
                            label,
                        });
                        if guides.len() >= MAX_ALIGNMENT_GUIDES {
                            return Ok(guides);
                        }
                    }
                }
            }
        }
        Ok(guides)
    }

    /// Computes a dimension readout when `OverlayMode::Dimensions` is active.
    pub fn compute_dimension_readout(
        &self,
        rect: &BoxRect,
        padding: &BoxSpacing,
        margin: &BoxSpacing,
    ) -> Result<Option<DimensionReadout>, DesignError> {
        rect.validate()?;
        padding.validate()?;
        if padding.top < 0.0 || padding.right < 0.0 || padding.bottom < 0.0 || padding.left < 0.0 {
            return Err(DesignError::InvalidOverlayConfig(
                "padding spacing values must be non-negative".to_owned(),
            ));
        }
        margin.validate()?;
        if !self.is_mode_active(OverlayMode::Dimensions) {
            return Ok(None);
        }
        let outer_width = (rect.width + padding.horizontal() + margin.horizontal()).max(0.0);
        let outer_height = (rect.height + padding.vertical() + margin.vertical()).max(0.0);
        if !outer_width.is_finite() || !outer_height.is_finite() {
            return Err(DesignError::InvalidOverlayConfig(
                "dimension readout overflow".to_owned(),
            ));
        }
        Ok(Some(DimensionReadout {
            content: *rect,
            padding: *padding,
            margin: *margin,
            outer_width,
            outer_height,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elem(handle: &str, epoch: u64) -> ElementRef {
        ElementRef {
            handle: handle.to_owned(),
            frame_epoch: epoch,
            role: "button".to_owned(),
            accessible_name: "Save".to_owned(),
        }
    }

    #[test]
    fn toggles_shortcuts_and_clears_on_disable() {
        let mut state = DesignOverlayState::new();
        assert!(!state.is_enabled());
        assert_eq!(state.handle_shortcut_key('x'), None);

        assert_eq!(state.handle_shortcut_key('a'), Some(OverlayMode::Alignment));
        assert!(state.is_enabled());
        assert!(state.is_mode_active(OverlayMode::Alignment));

        assert_eq!(state.handle_shortcut_key('G'), Some(OverlayMode::Grid));
        assert_eq!(
            state.handle_shortcut_key('d'),
            Some(OverlayMode::Dimensions)
        );
        assert_eq!(state.active_modes().len(), 3);

        // Toggling again turns the mode off.
        assert!(!state.toggle_mode(OverlayMode::Grid));
        assert!(!state.is_mode_active(OverlayMode::Grid));

        state.set_enabled(false);
        assert!(!state.is_enabled());
        assert!(state.active_modes().is_empty());
        assert!(state.selected_element().is_none());
    }

    #[test]
    fn validates_element_handle_and_epoch() {
        let mut state = DesignOverlayState::new();
        assert!(matches!(
            state.select_element(elem("bad", 1), 1),
            Err(DesignError::InvalidElementHandle(_))
        ));
        assert!(matches!(
            state.select_element(elem("@e1", 1), 2),
            Err(DesignError::StaleElementEpoch {
                expected: 2,
                got: 1
            })
        ));
        assert!(state.select_element(elem("@e1", 2), 2).is_ok());
        assert_eq!(
            state.selected_element().map(|e| e.handle.as_str()),
            Some("@e1")
        );
    }

    #[test]
    fn computes_alignment_guides_and_dimensions_when_active() -> Result<(), DesignError> {
        let mut state = DesignOverlayState::new();
        let target = BoxRect {
            x: 100.0,
            y: 40.0,
            width: 80.0,
            height: 32.0,
        };
        let sib = BoxRect {
            x: 101.0,
            y: 100.0,
            width: 120.0,
            height: 32.0,
        };
        let pad = BoxSpacing {
            top: 4.0,
            right: 8.0,
            bottom: 4.0,
            left: 8.0,
        };
        let margin = BoxSpacing {
            top: 2.0,
            right: 6.0,
            bottom: 2.0,
            left: 6.0,
        };

        assert!(
            state
                .compute_alignment_guides(&target, &[sib], 2.0)?
                .is_empty()
        );
        assert_eq!(
            state.compute_dimension_readout(&target, &pad, &margin)?,
            None
        );

        let _ = state.toggle_mode(OverlayMode::Alignment);
        let guides = state.compute_alignment_guides(&target, &[sib], 2.0)?;
        assert!(!guides.is_empty());
        assert!(guides.iter().any(|g| g.label == "left"));

        let _ = state.toggle_mode(OverlayMode::Dimensions);
        let readout = state
            .compute_dimension_readout(&target, &pad, &margin)?
            .ok_or_else(|| DesignError::InvalidOverlayConfig("expected readout".to_owned()))?;
        assert!((readout.outer_width - 108.0).abs() < f64::EPSILON);
        assert!((readout.outer_height - 44.0).abs() < f64::EPSILON);
        Ok(())
    }

    #[test]
    fn rejects_invalid_element_metadata_negative_padding_and_bad_siblings() {
        let mut state = DesignOverlayState::new();
        let bad_role = ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: 1,
            role: "button\x1b[31m".to_owned(),
            accessible_name: "Save".to_owned(),
        };
        assert!(state.select_element(bad_role, 1).is_err());

        let bad_name = ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: 1,
            role: "button".to_owned(),
            accessible_name: "Save\u{E0001}".to_owned(),
        };
        assert!(state.select_element(bad_name, 1).is_err());

        let rect = BoxRect {
            x: 0.0,
            y: 0.0,
            width: 10.0,
            height: 10.0,
        };
        let neg_pad = BoxSpacing {
            top: -1.0,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        };
        let zero = BoxSpacing {
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        };
        let _ = state.toggle_mode(OverlayMode::Dimensions);
        assert!(
            state
                .compute_dimension_readout(&rect, &neg_pad, &zero)
                .is_err()
        );

        let bad_sib = BoxRect {
            x: 0.0,
            y: 0.0,
            width: f64::NAN,
            height: 1.0,
        };
        assert!(
            state
                .compute_alignment_guides(&rect, &[bad_sib], 1.0)
                .is_err()
        );
    }
}
