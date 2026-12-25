//! Responsive viewport breakpoints and lossless morphing `LayoutTree` (`VER-SURF-26`).

use crate::{PaneId, PaneKind, WorkspaceMode};
use srx_proto::ChangeId;

/// Responsive breakpoint classes matching `specs/surfaces.md` Section 1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakpointClass {
    /// `< 600 px`: single-column mobile sheet.
    Compact,
    /// `600..=767 px`: slide-over drawer desktop.
    NarrowDesktop,
    /// `768..=1023 px`: two-pane split.
    Medium,
    /// `1024..=1919 px`: full morphing desktop.
    Expanded,
    /// `>= 1920 px`: ten-foot TV wallboard.
    TenFoot,
}

impl BreakpointClass {
    /// Maps a viewport width in logical pixels to its canonical breakpoint class.
    pub const fn from_width_px(width_px: u32) -> Self {
        if width_px < 600 {
            Self::Compact
        } else if width_px < 768 {
            Self::NarrowDesktop
        } else if width_px < 1024 {
            Self::Medium
        } else if width_px < 1920 {
            Self::Expanded
        } else {
            Self::TenFoot
        }
    }

    /// Returns the minimum touch target size in points (`>= 44 pt` on touch/medium classes).
    pub const fn min_touch_target_pt(self) -> u16 {
        match self {
            Self::Compact | Self::NarrowDesktop | Self::Medium => 44,
            Self::Expanded => 28,
            Self::TenFoot => 64,
        }
    }

    /// Returns the minimum Android touch target size in dp (`>= 48 dp` on touch/medium classes).
    pub const fn min_touch_target_android_dp(self) -> u16 {
        match self {
            Self::Compact | Self::NarrowDesktop | Self::Medium => 48,
            Self::Expanded => 28,
            Self::TenFoot => 64,
        }
    }
}

/// Computed layout visibility derived from viewport width and workspace mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutMetrics {
    pub breakpoint: BreakpointClass,
    pub left_rail_open: bool,
    pub fold_subagent_tree_to_breadcrumb: bool,
    pub min_touch_target_pt: u16,
}

/// Persistent pane metadata preserved across `ThreadFirst <-> IdeFull` morphs (`VER-SURF-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutPane {
    pub id: PaneId,
    pub kind: PaneKind,
    pub active_change_id: Option<ChangeId>,
    pub cursor_line: u32,
    pub pty_session_id: Option<u64>,
    pub visible: bool,
}

/// Lossless morphing workspace layout tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutTree {
    pub mode: WorkspaceMode,
    pub width_px: u32,
    pub panes: Vec<LayoutPane>,
    pub focused_pane: Option<PaneId>,
    pub morph_count: u64,
}

impl LayoutTree {
    /// Creates a default `ThreadFirst` workspace layout.
    pub fn new(width_px: u32) -> Self {
        Self {
            mode: WorkspaceMode::ThreadFirst,
            width_px,
            panes: vec![
                LayoutPane {
                    id: PaneId(1),
                    kind: PaneKind::ThreadTimeline,
                    active_change_id: None,
                    cursor_line: 0,
                    pty_session_id: None,
                    visible: true,
                },
                LayoutPane {
                    id: PaneId(2),
                    kind: PaneKind::Editor,
                    active_change_id: None,
                    cursor_line: 0,
                    pty_session_id: None,
                    visible: false,
                },
                LayoutPane {
                    id: PaneId(3),
                    kind: PaneKind::Terminal,
                    active_change_id: None,
                    cursor_line: 0,
                    pty_session_id: Some(100),
                    visible: false,
                },
                LayoutPane {
                    id: PaneId(4),
                    kind: PaneKind::DiffReview,
                    active_change_id: None,
                    cursor_line: 0,
                    pty_session_id: None,
                    visible: true,
                },
            ],
            focused_pane: Some(PaneId(1)),
            morph_count: 0,
        }
    }

    /// Computes responsive visibility metrics for the current width.
    pub fn metrics(&self) -> LayoutMetrics {
        let breakpoint = BreakpointClass::from_width_px(self.width_px);
        let narrow = matches!(
            breakpoint,
            BreakpointClass::Compact | BreakpointClass::NarrowDesktop
        );
        LayoutMetrics {
            breakpoint,
            left_rail_open: !narrow,
            fold_subagent_tree_to_breadcrumb: narrow,
            min_touch_target_pt: breakpoint.min_touch_target_pt(),
        }
    }

    /// Morphs between `ThreadFirst` and `IdeFull` without losing cursor, PTY, or `ChangeId`.
    pub fn morph(&mut self) -> WorkspaceMode {
        self.mode = match self.mode {
            WorkspaceMode::ThreadFirst => WorkspaceMode::IdeFull,
            WorkspaceMode::IdeFull => WorkspaceMode::ThreadFirst,
        };
        for pane in &mut self.panes {
            pane.visible = matches!(
                (self.mode, pane.kind),
                (
                    WorkspaceMode::ThreadFirst,
                    PaneKind::ThreadTimeline | PaneKind::DiffReview
                ) | (
                    WorkspaceMode::IdeFull,
                    PaneKind::Editor | PaneKind::Terminal | PaneKind::DiffReview,
                )
            );
        }
        let focus_visible = self
            .focused_pane
            .is_some_and(|fid| self.panes.iter().any(|p| p.id == fid && p.visible));
        if !focus_visible {
            self.focused_pane = self.panes.iter().find(|p| p.visible).map(|p| p.id);
        }
        self.morph_count = self.morph_count.saturating_add(1);
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn morph_moves_focus_off_hidden_pane_and_preserves_shared_visible_focus() {
        let mut tree = LayoutTree::new(1440);
        assert_eq!(tree.focused_pane, Some(PaneId(1)));

        assert_eq!(tree.morph(), WorkspaceMode::IdeFull);
        assert_eq!(tree.focused_pane, Some(PaneId(2)));

        // DiffReview (PaneId(4)) is visible in both modes and must keep focus.
        tree.focused_pane = Some(PaneId(4));
        assert_eq!(tree.morph(), WorkspaceMode::ThreadFirst);
        assert_eq!(tree.focused_pane, Some(PaneId(4)));

        // Focus Editor (PaneId(2)) in IdeFull, then morph back to ThreadFirst -> PaneId(1).
        assert_eq!(tree.morph(), WorkspaceMode::IdeFull);
        tree.focused_pane = Some(PaneId(2));
        assert_eq!(tree.morph(), WorkspaceMode::ThreadFirst);
        assert_eq!(tree.focused_pane, Some(PaneId(1)));
    }
}
