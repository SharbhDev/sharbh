//! Split-pane editor tree, tab bar, MRU switcher, and dockable panels (`FF-147`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero `gpui`, and `wasm32`-clean.

use crate::shell::{
    DESKTOP_MAX_INSPECTOR_WIDTH_PX, DESKTOP_MAX_RAIL_WIDTH_PX, DESKTOP_MIN_INSPECTOR_WIDTH_PX,
    DESKTOP_MIN_RAIL_WIDTH_PX, MAX_DRAWER_WIDTH_PX, MAX_RAIL_WIDTH_PX, MAX_TERMINAL_HEIGHT_PX,
    MIN_DRAWER_WIDTH_PX, MIN_RAIL_WIDTH_PX, MIN_TERMINAL_HEIGHT_PX,
};
use serde::{Deserialize, Serialize};

/// Effective dock widths and auto-collapse flags computed by [`clamp_dock_widths`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClampedDocks {
    pub rail_px: u32,
    pub inspector_px: u32,
    pub rail_collapsed: bool,
    pub inspector_collapsed: bool,
}

/// Computes deterministic dock widths that preserve `min_center_px` without mutating user prefs.
#[must_use]
pub fn clamp_dock_widths(
    viewport_w: u32,
    rail_open: bool,
    rail_px: u32,
    inspector_open: bool,
    inspector_px: u32,
    sash_px: u32,
    min_center_px: u32,
) -> ClampedDocks {
    if viewport_w < 640 {
        return ClampedDocks {
            rail_px: 0,
            inspector_px: 0,
            rail_collapsed: rail_open,
            inspector_collapsed: inspector_open,
        };
    }
    if viewport_w < 880 {
        let mut out_rail = 0u32;
        let mut rail_collapsed = false;
        if rail_open {
            let budget = viewport_w.saturating_sub(min_center_px.saturating_add(sash_px));
            if budget < DESKTOP_MIN_RAIL_WIDTH_PX {
                rail_collapsed = true;
            } else {
                out_rail = rail_px
                    .clamp(DESKTOP_MIN_RAIL_WIDTH_PX, DESKTOP_MAX_RAIL_WIDTH_PX)
                    .min(budget);
            }
        }
        return ClampedDocks {
            rail_px: out_rail,
            inspector_px: 0,
            rail_collapsed,
            inspector_collapsed: inspector_open,
        };
    }

    let mut r = if rail_open {
        rail_px.clamp(DESKTOP_MIN_RAIL_WIDTH_PX, DESKTOP_MAX_RAIL_WIDTH_PX)
    } else {
        0
    };
    let mut i = if inspector_open {
        inspector_px.clamp(
            DESKTOP_MIN_INSPECTOR_WIDTH_PX,
            DESKTOP_MAX_INSPECTOR_WIDTH_PX,
        )
    } else {
        0
    };
    let mut r_col = false;
    let mut i_col = false;

    let active_sashes = |has_r: bool, has_i: bool| -> u32 {
        let count = u32::from(has_r) + u32::from(has_i);
        sash_px.saturating_mul(count)
    };

    let over_budget = |cur_r: u32, cur_i: u32| -> u32 {
        let needed = cur_r
            .saturating_add(cur_i)
            .saturating_add(active_sashes(cur_r > 0, cur_i > 0))
            .saturating_add(min_center_px);
        needed.saturating_sub(viewport_w)
    };

    let mut excess = over_budget(r, i);
    if excess > 0 && i > DESKTOP_MIN_INSPECTOR_WIDTH_PX {
        let shrink = excess.min(i - DESKTOP_MIN_INSPECTOR_WIDTH_PX);
        i -= shrink;
        excess = over_budget(r, i);
    }
    if excess > 0 && r > DESKTOP_MIN_RAIL_WIDTH_PX {
        let shrink = excess.min(r - DESKTOP_MIN_RAIL_WIDTH_PX);
        r -= shrink;
        excess = over_budget(r, i);
    }
    if excess > 0 && i > 0 {
        i = 0;
        i_col = true;
        excess = over_budget(r, i);
    }
    if excess > 0 && r > 0 {
        r = 0;
        r_col = true;
    }

    ClampedDocks {
        rail_px: r,
        inspector_px: i,
        rail_collapsed: r_col,
        inspector_collapsed: i_col,
    }
}

/// Maximum nesting depth permitted in a [`SplitNode`] tree.
pub const MAX_SPLIT_DEPTH: usize = 8;
/// Maximum number of concurrent leaf panes permitted in one workspace.
pub const MAX_PANES: usize = 32;
/// Maximum tabs retained inside one [`PaneGroup`].
pub const MAX_TABS_PER_PANE: usize = 128;
/// Minimum clamped dock panel size in pixels.
pub const MIN_DOCK_SIZE_PX: u32 = 120;
/// Maximum clamped dock panel size in pixels.
pub const MAX_DOCK_SIZE_PX: u32 = 720;
/// Maximum UTF-8 byte length retained for one tab display title.
pub const MAX_TAB_TITLE_BYTES: usize = 256;

fn is_forbidden_title_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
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

fn sanitize_tab_title(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TAB_TITLE_BYTES));
    for ch in raw.chars() {
        if is_forbidden_title_char(ch) {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > MAX_TAB_TITLE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Split orientation between sibling panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PaneSplitAxis {
    Horizontal,
    Vertical,
}

/// Outer dock attachment side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DockSide {
    Left,
    Right,
    Bottom,
}

/// Panel kinds hosted inside Left, Right, or Bottom docks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DockPanelKind {
    Project,
    Outline,
    Git,
    Agent,
    Collab,
    Terminal,
    Diagnostics,
    Tasks,
    Debug,
}

impl DockPanelKind {
    /// Short display label for dock switcher pills.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Project => "Project",
            Self::Outline => "Outline",
            Self::Git => "Git",
            Self::Agent => "Agent",
            Self::Collab => "Collab",
            Self::Terminal => "Terminal",
            Self::Diagnostics => "Diagnostics",
            Self::Tasks => "Tasks",
            Self::Debug => "Debug",
        }
    }
}

/// Persistent state for one dockable side/bottom panel region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockState {
    pub open: bool,
    pub active_panel: DockPanelKind,
    pub size_px: u32,
}

impl DockState {
    /// Creates a dock state with clamped initial size (`120..=720 px`).
    pub const fn new(open: bool, active_panel: DockPanelKind, size_px: u32) -> Self {
        let clamped = if size_px < MIN_DOCK_SIZE_PX {
            MIN_DOCK_SIZE_PX
        } else if size_px > MAX_DOCK_SIZE_PX {
            MAX_DOCK_SIZE_PX
        } else {
            size_px
        };
        Self {
            open,
            active_panel,
            size_px: clamped,
        }
    }

    /// Creates a dock state clamped to the canonical bounds for `side`.
    pub const fn new_for_side(
        side: DockSide,
        open: bool,
        active_panel: DockPanelKind,
        size_px: u32,
    ) -> Self {
        let (min_px, max_px) = match side {
            DockSide::Left => (MIN_RAIL_WIDTH_PX as u32, MAX_RAIL_WIDTH_PX as u32),
            DockSide::Right => (MIN_DRAWER_WIDTH_PX as u32, MAX_DRAWER_WIDTH_PX as u32),
            DockSide::Bottom => (MIN_TERMINAL_HEIGHT_PX as u32, MAX_TERMINAL_HEIGHT_PX as u32),
        };
        let clamped = if size_px < min_px {
            min_px
        } else if size_px > max_px {
            max_px
        } else {
            size_px
        };
        Self {
            open,
            active_panel,
            size_px: clamped,
        }
    }

    /// Toggles visibility, or switches panel and opens if currently hidden.
    pub fn activate(&mut self, panel: DockPanelKind) {
        if self.open && self.active_panel == panel {
            self.open = false;
        } else {
            self.active_panel = panel;
            self.open = true;
        }
    }
}

/// Single open editor or multibuffer tab inside a [`PaneGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorTabItem {
    pub id: u64,
    pub rel_path: String,
    pub title: String,
    pub dirty: bool,
    pub pinned: bool,
    pub preview: bool,
    pub is_multibuffer: bool,
}

/// Leaf pane holding an ordered tab strip and MRU switch history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneGroup {
    pub id: u64,
    pub tabs: Vec<EditorTabItem>,
    pub active_tab: usize,
    pub mru_history: Vec<u64>,
}

impl PaneGroup {
    /// Creates an empty leaf pane group.
    pub const fn new(id: u64) -> Self {
        Self {
            id,
            tabs: Vec::new(),
            active_tab: 0,
            mru_history: Vec::new(),
        }
    }

    /// Returns the currently active tab, if any.
    pub fn active(&self) -> Option<&EditorTabItem> {
        self.tabs.get(self.active_tab)
    }

    /// Opens or focuses `rel_path`. Replaces an unpinned preview tab when `preview` is true.
    ///
    /// Never pushes past [`MAX_TABS_PER_PANE`]: when all tabs are pinned or dirty, returns the
    /// active tab ID instead of overflowing.
    pub fn open_tab(
        &mut self,
        next_tab_id: &mut u64,
        rel_path: &str,
        title: &str,
        preview: bool,
        is_multibuffer: bool,
    ) -> u64 {
        self.try_open_tab(next_tab_id, rel_path, title, preview, is_multibuffer)
            .unwrap_or_else(|| self.active().map_or(0, |t| t.id))
    }

    /// Opens or focuses `rel_path`, returning `None` if all [`MAX_TABS_PER_PANE`] tabs are pinned or dirty.
    pub fn try_open_tab(
        &mut self,
        next_tab_id: &mut u64,
        rel_path: &str,
        title: &str,
        preview: bool,
        is_multibuffer: bool,
    ) -> Option<u64> {
        if let Some(pos) = self
            .tabs
            .iter()
            .position(|t| t.rel_path == rel_path && t.is_multibuffer == is_multibuffer)
        {
            if !preview {
                self.tabs[pos].preview = false;
            }
            self.active_tab = pos;
            let id = self.tabs[pos].id;
            self.touch_mru(id);
            return Some(id);
        }

        let clean_title = sanitize_tab_title(title);

        if preview
            && let Some(prev_pos) = self
                .tabs
                .iter()
                .position(|t| t.preview && !t.pinned && !t.dirty)
        {
            let replaced_id = self.tabs[prev_pos].id;
            self.mru_history.retain(|&m| m != replaced_id);
            let id = *next_tab_id;
            *next_tab_id = next_tab_id.saturating_add(1);
            self.tabs[prev_pos] = EditorTabItem {
                id,
                rel_path: rel_path.to_owned(),
                title: clean_title,
                dirty: false,
                pinned: false,
                preview: true,
                is_multibuffer,
            };
            self.active_tab = prev_pos;
            self.touch_mru(id);
            return Some(id);
        }

        if self.tabs.len() >= MAX_TABS_PER_PANE {
            let evict = self.tabs.iter().position(|t| !t.pinned && !t.dirty)?;
            let evicted_id = self.tabs.remove(evict).id;
            self.mru_history.retain(|&m| m != evicted_id);
        }

        let id = *next_tab_id;
        *next_tab_id = next_tab_id.saturating_add(1);
        self.tabs.push(EditorTabItem {
            id,
            rel_path: rel_path.to_owned(),
            title: clean_title,
            dirty: false,
            pinned: false,
            preview,
            is_multibuffer,
        });
        self.active_tab = self.tabs.len().saturating_sub(1);
        self.touch_mru(id);
        Some(id)
    }

    /// Promotes a preview tab to permanent (e.g. after editing).
    pub fn promote_active_preview(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.preview = false;
        }
    }

    /// Toggles pin state on `tab_id`.
    pub fn toggle_pin(&mut self, tab_id: u64) -> bool {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.pinned = !tab.pinned;
            if tab.pinned {
                tab.preview = false;
            }
            return tab.pinned;
        }
        false
    }

    /// Sets dirty indicator across any matching `rel_path`.
    pub fn set_dirty(&mut self, rel_path: &str, dirty: bool) {
        for tab in &mut self.tabs {
            if tab.rel_path == rel_path {
                tab.dirty = dirty;
                if dirty {
                    tab.preview = false;
                }
            }
        }
    }

    /// Closes tab `tab_id` and selects the most recently used remaining tab.
    pub fn close_tab(&mut self, tab_id: u64) -> Option<EditorTabItem> {
        let pos = self.tabs.iter().position(|t| t.id == tab_id)?;
        let removed = self.tabs.remove(pos);
        self.mru_history.retain(|&id| id != tab_id);
        self.prune_stale_mru();
        if self.tabs.is_empty() {
            self.active_tab = 0;
        } else if let Some(&mru_id) = self.mru_history.first()
            && let Some(mru_pos) = self.tabs.iter().position(|t| t.id == mru_id)
        {
            self.active_tab = mru_pos;
        } else {
            self.active_tab = pos.min(self.tabs.len() - 1);
        }
        Some(removed)
    }

    /// Closes the currently active tab.
    pub fn close_active_tab(&mut self) -> Option<EditorTabItem> {
        let id = self.active()?.id;
        self.close_tab(id)
    }

    /// Switches to the next tab cyclically.
    pub fn next_tab(&mut self) {
        if !self.tabs.is_empty() {
            self.active_tab = (self.active_tab + 1) % self.tabs.len();
            if let Some(id) = self.active().map(|t| t.id) {
                self.touch_mru(id);
            }
        }
    }

    /// Switches to the previous tab cyclically.
    pub fn prev_tab(&mut self) {
        if !self.tabs.is_empty() {
            self.active_tab = if self.active_tab == 0 {
                self.tabs.len() - 1
            } else {
                self.active_tab - 1
            };
            if let Some(id) = self.active().map(|t| t.id) {
                self.touch_mru(id);
            }
        }
    }

    /// Removes stale or duplicate tab IDs from `mru_history` while preserving MRU order (`#618`).
    pub fn prune_stale_mru(&mut self) {
        let mut seen = Vec::with_capacity(self.mru_history.len());
        self.mru_history.retain(|&id| {
            if self.tabs.iter().any(|t| t.id == id) && !seen.contains(&id) {
                seen.push(id);
                true
            } else {
                false
            }
        });
    }

    /// Switches to the previous MRU tab when at least two tabs are open.
    pub fn switch_mru(&mut self) -> Option<u64> {
        self.prune_stale_mru();
        if self.mru_history.len() < 2 {
            return None;
        }
        let target_id = self.mru_history[1];
        let pos = self.tabs.iter().position(|t| t.id == target_id)?;
        self.active_tab = pos;
        self.touch_mru(target_id);
        Some(target_id)
    }

    fn touch_mru(&mut self, tab_id: u64) {
        self.mru_history.retain(|&id| id != tab_id);
        if self.tabs.iter().any(|t| t.id == tab_id) {
            self.mru_history.insert(0, tab_id);
        }
        self.prune_stale_mru();
    }
}

/// Recursive split-pane tree bounded by [`MAX_SPLIT_DEPTH`] and [`MAX_PANES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitNode {
    Leaf(PaneGroup),
    Split {
        axis: PaneSplitAxis,
        /// Split fraction for the first child in basis points (`1000..=9000`).
        ratio_bps: u16,
        children: Vec<SplitNode>,
    },
}

impl SplitNode {
    /// Counts leaf panes in this subtree.
    pub fn pane_count(&self) -> usize {
        match self {
            Self::Leaf(_) => 1,
            Self::Split { children, .. } => children.iter().map(Self::pane_count).sum(),
        }
    }

    /// Lists all leaf pane IDs in left-to-right / top-to-bottom order.
    pub fn leaf_ids(&self, out: &mut Vec<u64>) {
        match self {
            Self::Leaf(g) => out.push(g.id),
            Self::Split { children, .. } => {
                for c in children {
                    c.leaf_ids(out);
                }
            }
        }
    }

    /// Finds a leaf pane group by ID.
    pub fn find_pane(&self, pane_id: u64) -> Option<&PaneGroup> {
        match self {
            Self::Leaf(g) if g.id == pane_id => Some(g),
            Self::Leaf(_) => None,
            Self::Split { children, .. } => children.iter().find_map(|c| c.find_pane(pane_id)),
        }
    }

    /// Finds a leaf pane group mutably by ID.
    pub fn find_pane_mut(&mut self, pane_id: u64) -> Option<&mut PaneGroup> {
        match self {
            Self::Leaf(g) if g.id == pane_id => Some(g),
            Self::Leaf(_) => None,
            Self::Split { children, .. } => {
                children.iter_mut().find_map(|c| c.find_pane_mut(pane_id))
            }
        }
    }

    /// Updates dirty flag for `rel_path` across all leaf panes.
    pub fn set_dirty_all(&mut self, rel_path: &str, dirty: bool) {
        match self {
            Self::Leaf(g) => g.set_dirty(rel_path, dirty),
            Self::Split { children, .. } => {
                for c in children {
                    c.set_dirty_all(rel_path, dirty);
                }
            }
        }
    }

    fn split_leaf(
        &mut self,
        target_id: u64,
        axis: PaneSplitAxis,
        new_pane: PaneGroup,
        depth: usize,
    ) -> bool {
        if depth >= MAX_SPLIT_DEPTH {
            return false;
        }
        match self {
            Self::Leaf(existing) if existing.id == target_id => {
                let left = Self::Leaf(existing.clone());
                let right = Self::Leaf(new_pane);
                *self = Self::Split {
                    axis,
                    ratio_bps: 5_000,
                    children: vec![left, right],
                };
                true
            }
            Self::Leaf(_) => false,
            Self::Split { children, .. } => {
                for child in children.iter_mut() {
                    if child.split_leaf(target_id, axis, new_pane.clone(), depth + 1) {
                        return true;
                    }
                }
                false
            }
        }
    }

    fn close_leaf(&mut self, target_id: u64) -> bool {
        let Self::Split { children, .. } = self else {
            return false;
        };
        if let Some(pos) = children
            .iter()
            .position(|c| matches!(c, Self::Leaf(g) if g.id == target_id))
        {
            children.remove(pos);
            if children.len() == 1 {
                let remaining = children.remove(0);
                *self = remaining;
            }
            return true;
        }
        for child in children.iter_mut() {
            if child.close_leaf(target_id) {
                return true;
            }
        }
        false
    }

    fn resize_parent_of(&mut self, target_id: u64, ratio_bps: u16) -> bool {
        let clamped = ratio_bps.clamp(1_000, 9_000);
        let Self::Split {
            ratio_bps: cur,
            children,
            ..
        } = self
        else {
            return false;
        };
        if children
            .iter()
            .any(|c| matches!(c, Self::Leaf(g) if g.id == target_id))
        {
            *cur = clamped;
            return true;
        }
        children
            .iter_mut()
            .any(|c| c.resize_parent_of(target_id, clamped))
    }
}

/// Complete headless split-pane workspace and dock controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSplitState {
    pub root: SplitNode,
    pub focused_pane_id: u64,
    pub zoomed_pane_id: Option<u64>,
    pub left_dock: DockState,
    pub right_dock: DockState,
    pub bottom_dock: DockState,
    next_pane_id: u64,
    next_tab_id: u64,
}

impl Default for WorkspaceSplitState {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceSplitState {
    /// Creates a single-pane workspace with default collapsed docks.
    pub fn new() -> Self {
        Self {
            root: SplitNode::Leaf(PaneGroup::new(1)),
            focused_pane_id: 1,
            zoomed_pane_id: None,
            left_dock: DockState::new(true, DockPanelKind::Project, 240),
            right_dock: DockState::new(false, DockPanelKind::Agent, 320),
            bottom_dock: DockState::new(false, DockPanelKind::Terminal, 220),
            next_pane_id: 2,
            next_tab_id: 1,
        }
    }

    /// Returns the focused pane group.
    pub fn focused_pane(&self) -> Option<&PaneGroup> {
        self.root.find_pane(self.focused_pane_id)
    }

    /// Returns the focused pane group mutably.
    pub fn focused_pane_mut(&mut self) -> Option<&mut PaneGroup> {
        self.root.find_pane_mut(self.focused_pane_id)
    }

    /// Focuses `pane_id` when it exists in the split tree.
    pub fn focus_pane(&mut self, pane_id: u64) -> bool {
        if self.root.find_pane(pane_id).is_some() {
            self.focused_pane_id = pane_id;
            true
        } else {
            false
        }
    }

    /// Opens or focuses a tab inside the currently focused pane.
    pub fn open_tab(
        &mut self,
        rel_path: &str,
        title: &str,
        preview: bool,
        is_multibuffer: bool,
    ) -> u64 {
        let mut next_tab = self.next_tab_id;
        let id = self
            .root
            .find_pane_mut(self.focused_pane_id)
            .map(|p| p.open_tab(&mut next_tab, rel_path, title, preview, is_multibuffer))
            .unwrap_or(0);
        self.next_tab_id = next_tab;
        id
    }

    /// Splits the focused pane along `axis` and focuses the new pane.
    /// Copies the active tab reference so the user immediately sees the file in both panes.
    pub fn split_pane(&mut self, axis: PaneSplitAxis) -> Option<u64> {
        if self.root.pane_count() >= MAX_PANES {
            return None;
        }
        let new_id = self.next_pane_id;
        let mut new_group = PaneGroup::new(new_id);
        if let Some(active) = self.focused_pane().and_then(PaneGroup::active).cloned() {
            let mut next_tab = self.next_tab_id;
            new_group.open_tab(
                &mut next_tab,
                &active.rel_path,
                &active.title,
                false,
                active.is_multibuffer,
            );
            self.next_tab_id = next_tab;
        }
        if self
            .root
            .split_leaf(self.focused_pane_id, axis, new_group, 0)
        {
            self.next_pane_id = self.next_pane_id.saturating_add(1);
            self.focused_pane_id = new_id;
            self.zoomed_pane_id = None;
            Some(new_id)
        } else {
            None
        }
    }

    /// Closes `pane_id` when more than one pane exists.
    pub fn close_pane(&mut self, pane_id: u64) -> bool {
        if self.root.pane_count() <= 1 {
            return false;
        }
        if !self.root.close_leaf(pane_id) {
            return false;
        }
        if self.zoomed_pane_id == Some(pane_id) {
            self.zoomed_pane_id = None;
        }
        if self.focused_pane_id == pane_id {
            let mut ids = Vec::new();
            self.root.leaf_ids(&mut ids);
            if let Some(&first) = ids.first() {
                self.focused_pane_id = first;
            }
        }
        true
    }

    /// Toggles zoom on the focused pane.
    pub fn toggle_zoom(&mut self) -> Option<u64> {
        if self.zoomed_pane_id == Some(self.focused_pane_id) {
            self.zoomed_pane_id = None;
        } else {
            self.zoomed_pane_id = Some(self.focused_pane_id);
        }
        self.zoomed_pane_id
    }

    /// Resizes the immediate split parent containing `pane_id`.
    pub fn resize_split(&mut self, pane_id: u64, ratio_bps: u16) -> bool {
        self.root.resize_parent_of(pane_id, ratio_bps)
    }

    /// Toggles or activates a panel on `side`.
    pub fn toggle_dock(&mut self, side: DockSide, panel: Option<DockPanelKind>) {
        let dock = match side {
            DockSide::Left => &mut self.left_dock,
            DockSide::Right => &mut self.right_dock,
            DockSide::Bottom => &mut self.bottom_dock,
        };
        if let Some(p) = panel {
            dock.activate(p);
        } else {
            dock.open = !dock.open;
        }
    }

    /// Builds a [`WorkspaceSplitState`] seeded from an existing [`crate::workbench::EditorGrid`].
    #[cfg(feature = "editor")]
    pub fn from_editor_grid(grid: &crate::workbench::EditorGrid) -> Self {
        let mut ws = Self::new();
        let mut first = true;
        for group in grid.groups() {
            let pane_id = if first {
                first = false;
                ws.focused_pane_id
            } else {
                let axis = match group.split_axis {
                    Some(crate::workbench::SplitAxis::Vertical) => PaneSplitAxis::Vertical,
                    _ => PaneSplitAxis::Horizontal,
                };
                ws.split_pane(axis).unwrap_or(ws.focused_pane_id)
            };
            if let Some(pane) = ws.root.find_pane_mut(pane_id) {
                pane.tabs.clear();
                for tab in &group.tabs {
                    pane.open_tab(
                        &mut ws.next_tab_id,
                        &tab.path,
                        &tab.title,
                        tab.preview,
                        false,
                    );
                }
            }
        }
        ws
    }
}

/// Maximum tabs selected simultaneously in Desktop split view (`FF-176`).
pub const MAX_MULTI_SELECT_TABS_DESKTOP: usize = 4;

/// Maximum tabs selected simultaneously in SSH TUI split view (`>= 100` columns).
pub const MAX_MULTI_SELECT_TABS_TUI: usize = 2;

/// Toggles `tab_id` inside a bounded multi-select tab list. Returns `true` when selected.
pub fn toggle_multi_select_tab(selected: &mut Vec<u64>, tab_id: u64, max_tabs: usize) -> bool {
    if let Some(pos) = selected.iter().position(|&id| id == tab_id) {
        selected.remove(pos);
        return false;
    }
    if selected.len() >= max_tabs {
        return false;
    }
    selected.push(tab_id);
    true
}

#[cfg(test)]
mod mru_pruning_tests {
    use super::*;

    #[test]
    fn switch_mru_prunes_stale_and_duplicate_ids_618() {
        let mut group = PaneGroup::new(1);
        let mut next = 1u64;
        let t1 = group.open_tab(&mut next, "a.rs", "a.rs", false, false);
        let t2 = group.open_tab(&mut next, "b.rs", "b.rs", false, false);
        group.mru_history = vec![999, t2, t2, 888, t1];
        assert_eq!(group.switch_mru(), Some(t1));
        assert_eq!(group.mru_history, vec![t1, t2]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dock_state_clamps_initial_size_and_sanitizes_tab_titles() {
        let too_small = DockState::new(true, DockPanelKind::Project, 0);
        assert_eq!(too_small.size_px, MIN_DOCK_SIZE_PX);
        let too_big = DockState::new(true, DockPanelKind::Project, u32::MAX);
        assert_eq!(too_big.size_px, MAX_DOCK_SIZE_PX);

        let mut pane = PaneGroup::new(1);
        let mut next_id = 1;
        let _ = pane.open_tab(
            &mut next_id,
            "src/a.rs",
            "a\x1b[31m\u{202E}\u{E0001}.rs",
            false,
            false,
        );
        let title = pane.active().map(|t| t.title.as_str()).unwrap_or("");
        assert!(!title.contains('\x1b'));
        assert!(!title.contains('\u{202E}'));
        assert!(!title.contains('\u{E0001}'));
    }

    #[test]
    fn preview_replacement_prunes_mru_and_pinned_pane_enforces_tab_cap() {
        let mut pane = PaneGroup::new(1);
        let mut next_id = 1;
        let perm_id = pane.open_tab(&mut next_id, "src/main.rs", "main.rs", false, false);
        let prev1 = pane.open_tab(&mut next_id, "src/p1.rs", "p1.rs", true, false);
        let prev2 = pane.open_tab(&mut next_id, "src/p2.rs", "p2.rs", true, false);
        assert!(!pane.mru_history.contains(&prev1));
        assert_eq!(pane.active().map(|t| t.id), Some(prev2));
        assert_eq!(pane.switch_mru(), Some(perm_id));

        let mut capped = PaneGroup::new(2);
        let mut cap_id = 1;
        for i in 0..MAX_TABS_PER_PANE {
            let tid = capped.open_tab(
                &mut cap_id,
                &format!("src/f{i}.rs"),
                &format!("f{i}.rs"),
                false,
                false,
            );
            assert!(capped.toggle_pin(tid));
        }
        assert_eq!(capped.tabs.len(), MAX_TABS_PER_PANE);
        let _ = capped.open_tab(&mut cap_id, "src/overflow.rs", "overflow.rs", false, false);
        assert_eq!(capped.tabs.len(), MAX_TABS_PER_PANE);
    }
}
