//! Headless workbench models (`FF-148`, `FF-149`): `EditorGrid` split groups and tabs,
//! secondary side bar, bottom panel, breadcrumbs, Zen mode, centered and named layouts,
//! custom menu bar / context menus, and unified Command Palette / Quick Open state.
//!
//! Strictly `wasm32`-clean, `#![forbid(unsafe_code)]`, and zero `gpui`.

use crate::types::SurfaceError;
use serde::{Deserialize, Serialize};
use srx_editor::score_fuzzy;
use std::collections::BTreeMap;

/// Maximum simultaneous editor groups inside [`EditorGrid`].
pub const MAX_EDITOR_GROUPS: usize = 16;

/// Maximum open tabs allowed inside one [`EditorGroup`].
pub const MAX_TABS_PER_GROUP: usize = 128;

/// Maximum saved presets inside [`NamedLayoutRegistry`].
pub const MAX_NAMED_LAYOUTS: usize = 32;

/// Maximum items loaded into [`QuickInputState`].
pub const MAX_QUICK_PICK_ITEMS: usize = 5_000;

/// Maximum segments retained inside [`BreadcrumbTrail`].
pub const MAX_BREADCRUMBS: usize = 64;

/// Maximum UTF-8 byte length for a tab path inside [`EditorGrid`].
pub const MAX_TAB_PATH_BYTES: usize = 1_024;

/// Maximum UTF-8 byte length for a tab title inside [`EditorGrid`].
pub const MAX_TAB_TITLE_BYTES: usize = 256;

/// Maximum UTF-8 byte length for a saved layout name inside [`NamedLayoutRegistry`].
pub const MAX_LAYOUT_NAME_BYTES: usize = 128;

fn is_forbidden_workbench_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_workbench_field(
    field: &str,
    value: &str,
    max_bytes: usize,
) -> Result<(), SurfaceError> {
    if value.trim().is_empty() || value != value.trim() {
        return Err(SurfaceError::Platform(format!(
            "{field} must be non-empty without leading or trailing whitespace"
        )));
    }
    if value.len() > max_bytes {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("{field} exceeds {max_bytes} bytes"),
        });
    }
    if value.chars().any(is_forbidden_workbench_char) {
        return Err(SurfaceError::Platform(format!(
            "{field} contains forbidden control or invisible formatting characters"
        )));
    }
    Ok(())
}

/// Split direction for creating a new editor group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitAxis {
    Horizontal,
    Vertical,
}

/// Stable identifier for an [`EditorGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EditorGroupId(pub u32);

/// Stable identifier for an [`EditorTab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EditorTabId(pub u64);

/// Single open document tab inside an [`EditorGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorTab {
    pub id: EditorTabId,
    pub path: String,
    pub title: String,
    pub dirty: bool,
    pub pinned: bool,
    pub preview: bool,
    pub read_only: bool,
    pub mru_tick: u64,
}

/// Group of editor tabs with one active selection and optional lock flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorGroup {
    pub id: EditorGroupId,
    pub split_axis: Option<SplitAxis>,
    pub tabs: Vec<EditorTab>,
    pub active_tab: Option<EditorTabId>,
    pub locked: bool,
}

/// Multi-group split editor workbench grid (`FF-148`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorGrid {
    groups: Vec<EditorGroup>,
    active_group: EditorGroupId,
    next_group_id: u32,
    next_tab_id: u64,
    mru_clock: u64,
}

impl Default for EditorGrid {
    fn default() -> Self {
        Self::new()
    }
}

impl EditorGrid {
    /// Creates a grid with one unlocked empty group (`EditorGroupId(1)`).
    pub fn new() -> Self {
        Self {
            groups: vec![EditorGroup {
                id: EditorGroupId(1),
                split_axis: None,
                tabs: Vec::new(),
                active_tab: None,
                locked: false,
            }],
            active_group: EditorGroupId(1),
            next_group_id: 2,
            next_tab_id: 1,
            mru_clock: 1,
        }
    }

    fn tick_mru(&mut self) -> u64 {
        let t = self.mru_clock;
        self.mru_clock = self.mru_clock.saturating_add(1);
        t
    }

    /// Returns all editor groups in display order.
    pub fn groups(&self) -> &[EditorGroup] {
        &self.groups
    }

    /// Returns the currently focused group ID.
    pub const fn active_group_id(&self) -> EditorGroupId {
        self.active_group
    }

    /// Focuses an existing group. Returns `false` if not found.
    pub fn focus_group(&mut self, group_id: EditorGroupId) -> bool {
        if self.groups.iter().any(|g| g.id == group_id) {
            self.active_group = group_id;
            true
        } else {
            false
        }
    }

    /// Returns the active tab inside the active group.
    pub fn active_tab(&self) -> Option<&EditorTab> {
        let group = self.groups.iter().find(|g| g.id == self.active_group)?;
        let tab_id = group.active_tab?;
        group.tabs.iter().find(|t| t.id == tab_id)
    }

    /// Opens or focuses `path` inside `group_id`.
    ///
    /// Reuses an existing unpinned clean preview tab when `preview == true`.
    pub fn open_tab(
        &mut self,
        group_id: EditorGroupId,
        path: impl Into<String>,
        title: impl Into<String>,
        preview: bool,
    ) -> Result<EditorTabId, SurfaceError> {
        let path = path.into();
        let title = title.into();
        validate_workbench_field("tab path", &path, MAX_TAB_PATH_BYTES)?;
        validate_workbench_field("tab title", &title, MAX_TAB_TITLE_BYTES)?;
        let tick = self.tick_mru();
        let Some(g_idx) = self.groups.iter().position(|g| g.id == group_id) else {
            return Err(SurfaceError::Platform(format!(
                "editor group {} not found",
                group_id.0
            )));
        };

        if let Some(existing) = self.groups[g_idx].tabs.iter_mut().find(|t| t.path == path) {
            if !preview {
                existing.preview = false;
            }
            existing.mru_tick = tick;
            let id = existing.id;
            self.groups[g_idx].active_tab = Some(id);
            self.active_group = group_id;
            return Ok(id);
        }

        if preview
            && let Some(prev_tab) = self.groups[g_idx]
                .tabs
                .iter_mut()
                .find(|t| t.preview && !t.pinned && !t.dirty)
        {
            prev_tab.path = path;
            prev_tab.title = title;
            prev_tab.mru_tick = tick;
            let id = prev_tab.id;
            self.groups[g_idx].active_tab = Some(id);
            self.active_group = group_id;
            return Ok(id);
        }

        if self.groups[g_idx].tabs.len() >= MAX_TABS_PER_GROUP {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("editor group exceeds {MAX_TABS_PER_GROUP} tabs"),
            });
        }

        let id = EditorTabId(self.next_tab_id);
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        self.groups[g_idx].tabs.push(EditorTab {
            id,
            path,
            title,
            dirty: false,
            pinned: false,
            preview,
            read_only: false,
            mru_tick: tick,
        });
        self.groups[g_idx].active_tab = Some(id);
        self.active_group = group_id;
        Ok(id)
    }

    /// Updates dirty status; setting `dirty = true` promotes preview tabs to permanent.
    pub fn mark_dirty(&mut self, tab_id: EditorTabId, dirty: bool) -> bool {
        for g in &mut self.groups {
            if let Some(t) = g.tabs.iter_mut().find(|t| t.id == tab_id) {
                t.dirty = dirty;
                if dirty {
                    t.preview = false;
                }
                return true;
            }
        }
        false
    }

    /// Pins or unpins a tab, moving pinned tabs before unpinned tabs.
    pub fn pin_tab(&mut self, tab_id: EditorTabId, pinned: bool) -> bool {
        for g in &mut self.groups {
            if let Some(pos) = g.tabs.iter().position(|t| t.id == tab_id) {
                g.tabs[pos].pinned = pinned;
                if pinned {
                    g.tabs[pos].preview = false;
                }
                g.tabs.sort_by_key(|t| !t.pinned);
                return true;
            }
        }
        false
    }

    /// Closes `tab_id` and selects the most recently used remaining tab in the group.
    pub fn close_tab(&mut self, tab_id: EditorTabId) -> Option<EditorTab> {
        for g in &mut self.groups {
            if let Some(pos) = g.tabs.iter().position(|t| t.id == tab_id) {
                let removed = g.tabs.remove(pos);
                if g.active_tab == Some(tab_id) {
                    g.active_tab = g.tabs.iter().max_by_key(|t| t.mru_tick).map(|t| t.id);
                }
                return Some(removed);
            }
        }
        None
    }

    /// Splits `source_group` along `axis` and focuses the new empty group.
    pub fn split_group(
        &mut self,
        source_group: EditorGroupId,
        axis: SplitAxis,
    ) -> Result<EditorGroupId, SurfaceError> {
        if self.groups.len() >= MAX_EDITOR_GROUPS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("editor grid exceeds {MAX_EDITOR_GROUPS} groups"),
            });
        }
        let Some(pos) = self.groups.iter().position(|g| g.id == source_group) else {
            return Err(SurfaceError::Platform(format!(
                "source editor group {} not found",
                source_group.0
            )));
        };
        let new_id = EditorGroupId(self.next_group_id);
        self.next_group_id = self.next_group_id.saturating_add(1);
        self.groups.insert(
            pos + 1,
            EditorGroup {
                id: new_id,
                split_axis: Some(axis),
                tabs: Vec::new(),
                active_tab: None,
                locked: false,
            },
        );
        self.active_group = new_id;
        Ok(new_id)
    }

    /// Moves `tab_id` into `target_group` and makes it active there.
    pub fn move_tab(
        &mut self,
        tab_id: EditorTabId,
        target_group: EditorGroupId,
    ) -> Result<(), SurfaceError> {
        let Some(dst_idx) = self.groups.iter().position(|g| g.id == target_group) else {
            return Err(SurfaceError::Platform(format!(
                "target editor group {} not found",
                target_group.0
            )));
        };
        if self.groups[dst_idx].tabs.len() >= MAX_TABS_PER_GROUP {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("target group exceeds {MAX_TABS_PER_GROUP} tabs"),
            });
        }
        let Some(mut tab) = self.close_tab(tab_id) else {
            return Err(SurfaceError::Platform(format!(
                "editor tab {} not found",
                tab_id.0
            )));
        };
        tab.mru_tick = self.tick_mru();
        let Some(dst_idx) = self.groups.iter().position(|g| g.id == target_group) else {
            return Err(SurfaceError::Platform(
                "target group disappeared".to_owned(),
            ));
        };
        self.groups[dst_idx].active_tab = Some(tab.id);
        self.groups[dst_idx].tabs.push(tab);
        self.active_group = target_group;
        Ok(())
    }

    /// Reorders `tab_id` within `group_id` to `new_index` (clamped).
    pub fn reorder_tab(
        &mut self,
        group_id: EditorGroupId,
        tab_id: EditorTabId,
        new_index: usize,
    ) -> bool {
        let Some(g) = self.groups.iter_mut().find(|g| g.id == group_id) else {
            return false;
        };
        let Some(pos) = g.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        let tab = g.tabs.remove(pos);
        let dst = new_index.min(g.tabs.len());
        g.tabs.insert(dst, tab);
        true
    }

    /// Lists all open tabs in descending MRU order across all groups.
    pub fn mru_tabs(&self) -> Vec<&EditorTab> {
        let mut all: Vec<&EditorTab> = self.groups.iter().flat_map(|g| g.tabs.iter()).collect();
        all.sort_by_key(|t| std::cmp::Reverse(t.mru_tick));
        all
    }
}

/// Secondary (right-hand) side bar layout state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecondarySideBarState {
    pub visible: bool,
    pub width_px: u16,
    pub active_view: String,
}

impl Default for SecondarySideBarState {
    fn default() -> Self {
        Self {
            visible: false,
            width_px: 320,
            active_view: "outline".to_owned(),
        }
    }
}

/// Tab selection inside the bottom IDE panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BottomPanelTab {
    Problems,
    Output,
    DebugConsole,
    #[default]
    Terminal,
    Tasks,
    Processes,
}

/// Bottom IDE panel state with aggregated problem counts `(errors, warnings)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BottomPanelState {
    pub visible: bool,
    pub maximized: bool,
    pub height_px: u16,
    pub active_tab: BottomPanelTab,
    pub problem_counts: (u32, u32),
}

impl Default for BottomPanelState {
    fn default() -> Self {
        Self {
            visible: true,
            maximized: false,
            height_px: 220,
            active_tab: BottomPanelTab::Terminal,
            problem_counts: (0, 0),
        }
    }
}

/// Kind of segment in a breadcrumb bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreadcrumbKind {
    Folder,
    File,
    Symbol,
}

/// Single clickable breadcrumb element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreadcrumbItem {
    pub label: String,
    pub kind: BreadcrumbKind,
    pub target: String,
}

/// Bounded breadcrumb navigation trail.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreadcrumbTrail {
    pub items: Vec<BreadcrumbItem>,
}

impl BreadcrumbTrail {
    /// Replaces breadcrumb items, truncating to [`MAX_BREADCRUMBS`].
    pub fn set_items(&mut self, items: Vec<BreadcrumbItem>) {
        self.items = items;
        if self.items.len() > MAX_BREADCRUMBS {
            self.items.truncate(MAX_BREADCRUMBS);
        }
    }
}

/// Saved chrome visibility captured before entering Zen Mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZenModeSnapshot {
    pub primary_sidebar: bool,
    pub secondary_sidebar: bool,
    pub bottom_panel: bool,
    pub status_bar: bool,
    pub activity_bar: bool,
}

/// Zen Mode toggle restoring previous chrome flags on exit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZenModeState {
    pub active: bool,
    saved: Option<ZenModeSnapshot>,
}

impl ZenModeState {
    /// Enters Zen Mode and returns the snapshot to hide all chrome.
    pub fn enter(&mut self, current: ZenModeSnapshot) -> ZenModeSnapshot {
        if !self.active {
            self.saved = Some(current);
            self.active = true;
        }
        ZenModeSnapshot {
            primary_sidebar: false,
            secondary_sidebar: false,
            bottom_panel: false,
            status_bar: false,
            activity_bar: false,
        }
    }

    /// Exits Zen Mode and returns the saved snapshot if active.
    pub fn exit(&mut self) -> Option<ZenModeSnapshot> {
        if !self.active {
            return None;
        }
        self.active = false;
        self.saved.take()
    }
}

/// Centered editor column layout state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CenteredLayoutState {
    pub enabled: bool,
    pub max_editor_width_px: u16,
}

impl Default for CenteredLayoutState {
    fn default() -> Self {
        Self {
            enabled: false,
            max_editor_width_px: 1_200,
        }
    }
}

/// Saved named workbench layout preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedLayout {
    pub name: String,
    pub primary_sidebar: bool,
    pub secondary_sidebar: bool,
    pub bottom_panel: bool,
    pub bottom_tab: BottomPanelTab,
    pub centered: bool,
    pub group_count: u16,
}

/// Bounded registry of saved [`NamedLayout`] entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedLayoutRegistry {
    layouts: BTreeMap<String, NamedLayout>,
}

impl NamedLayoutRegistry {
    /// Saves or replaces a layout preset, enforcing [`MAX_NAMED_LAYOUTS`].
    pub fn save(&mut self, layout: NamedLayout) -> Result<(), SurfaceError> {
        validate_workbench_field("layout name", &layout.name, MAX_LAYOUT_NAME_BYTES)?;
        if !self.layouts.contains_key(&layout.name) && self.layouts.len() >= MAX_NAMED_LAYOUTS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("named layout registry exceeds {MAX_NAMED_LAYOUTS} entries"),
            });
        }
        self.layouts.insert(layout.name.clone(), layout);
        Ok(())
    }

    /// Looks up a layout preset by name.
    pub fn get(&self, name: &str) -> Option<&NamedLayout> {
        self.layouts.get(name)
    }

    /// Removes a layout preset by name.
    pub fn delete(&mut self, name: &str) -> bool {
        self.layouts.remove(name).is_some()
    }

    /// Lists all saved layouts in sorted name order.
    pub fn list(&self) -> Vec<&NamedLayout> {
        self.layouts.values().collect()
    }
}

/// Single entry inside a custom menu bar section or context menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuItemEntry {
    pub id: String,
    pub label: String,
    pub command_id: String,
    pub shortcut_hint: Option<String>,
    pub enabled: bool,
    pub checked: bool,
    pub separator_after: bool,
}

/// Top-level menu bar dropdown section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuBarSection {
    pub id: String,
    pub title: String,
    pub items: Vec<MenuItemEntry>,
}

/// Positioned context menu state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuState {
    pub anchor_x: i32,
    pub anchor_y: i32,
    pub items: Vec<MenuItemEntry>,
    pub selected: usize,
}

/// Unified Command Palette and Quick Open provider prefixes (`FF-149`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuickAccessPrefix {
    File,
    Command,
    DocSymbol,
    WorkspaceSymbol,
    GotoLine,
    Terminal,
    View,
    Debug,
    Extensions,
}

/// Parses a Quick Open query prefix (`>`, `@`, `#`, `:`, `term `, `view `, `debug `, `ext `).
pub fn parse_quick_access_query(raw: &str) -> (QuickAccessPrefix, &str) {
    let trimmed = raw.trim_start();
    if let Some(rest) = trimmed.strip_prefix('>') {
        (QuickAccessPrefix::Command, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix('@') {
        (QuickAccessPrefix::DocSymbol, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix('#') {
        (QuickAccessPrefix::WorkspaceSymbol, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix(':') {
        (QuickAccessPrefix::GotoLine, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix("term ") {
        (QuickAccessPrefix::Terminal, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix("view ") {
        (QuickAccessPrefix::View, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix("debug ") {
        (QuickAccessPrefix::Debug, rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix("ext ") {
        (QuickAccessPrefix::Extensions, rest.trim_start())
    } else {
        (QuickAccessPrefix::File, trimmed)
    }
}

/// Single selectable entry inside [`QuickInputState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickPickItem {
    pub id: String,
    pub label: String,
    pub description: Option<String>,
    pub detail: Option<String>,
    pub prefix: QuickAccessPrefix,
    pub pinned: bool,
    pub selected: bool,
}

/// Headless Command Palette / Quick Open filter and ranking model.
#[derive(Debug, Clone, Default)]
pub struct QuickInputState {
    query: String,
    active_prefix: Option<QuickAccessPrefix>,
    items: Vec<QuickPickItem>,
    filtered_indices: Vec<usize>,
    cursor: usize,
}

impl QuickInputState {
    /// Creates an empty Quick Input state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads items capped at [`MAX_QUICK_PICK_ITEMS`] and refreshes filtering.
    pub fn set_items(&mut self, mut items: Vec<QuickPickItem>) {
        if items.len() > MAX_QUICK_PICK_ITEMS {
            items.truncate(MAX_QUICK_PICK_ITEMS);
        }
        self.items = items;
        self.recompute();
    }

    /// Updates query string, parses prefix, and recomputes fuzzy ranking.
    pub fn set_query(&mut self, query: impl Into<String>) {
        self.query = query.into();
        let (prefix, _) = parse_quick_access_query(&self.query);
        self.active_prefix = Some(prefix);
        self.recompute();
    }

    /// Returns the parsed active prefix.
    pub fn active_prefix(&self) -> QuickAccessPrefix {
        self.active_prefix.unwrap_or(QuickAccessPrefix::File)
    }

    /// Returns indices into the loaded item slice in ranked order.
    pub fn filtered_indices(&self) -> &[usize] {
        &self.filtered_indices
    }

    /// Returns the highlighted filtered item.
    pub fn active_item(&self) -> Option<&QuickPickItem> {
        let idx = *self.filtered_indices.get(self.cursor)?;
        self.items.get(idx)
    }

    /// Moves selection down with wrap-around.
    pub fn select_next(&mut self) {
        if !self.filtered_indices.is_empty() {
            self.cursor = (self.cursor + 1) % self.filtered_indices.len();
        }
    }

    /// Moves selection up with wrap-around.
    pub fn select_prev(&mut self) {
        if !self.filtered_indices.is_empty() {
            if self.cursor == 0 {
                self.cursor = self.filtered_indices.len() - 1;
            } else {
                self.cursor -= 1;
            }
        }
    }

    /// Toggles pin status on the currently highlighted item and re-ranks.
    pub fn toggle_pin(&mut self) -> bool {
        let Some(&idx) = self.filtered_indices.get(self.cursor) else {
            return false;
        };
        let Some(item) = self.items.get_mut(idx) else {
            return false;
        };
        item.pinned = !item.pinned;
        let pinned = item.pinned;
        self.recompute();
        if let Some(new_pos) = self.filtered_indices.iter().position(|&i| i == idx) {
            self.cursor = new_pos;
        }
        pinned
    }

    fn recompute(&mut self) {
        let (prefix, needle) = parse_quick_access_query(&self.query);
        let mut ranked: Vec<(bool, i32, usize)> = Vec::new();
        for (idx, item) in self.items.iter().enumerate() {
            if item.prefix != prefix {
                continue;
            }
            if needle.is_empty() {
                ranked.push((item.pinned, 0, idx));
            } else if let Some(m) = score_fuzzy(needle, &item.label) {
                ranked.push((item.pinned, m.score, idx));
            }
        }
        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        self.filtered_indices = ranked.into_iter().map(|(_, _, idx)| idx).collect();
        if self.cursor >= self.filtered_indices.len() {
            self.cursor = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_tab_and_named_layout_enforce_field_bounds_and_invisibles() {
        let mut grid = EditorGrid::new();
        let g1 = grid.active_group_id();

        assert!(grid.open_tab(g1, "", "main.rs", false).is_err());
        assert!(grid.open_tab(g1, " src/main.rs", "main.rs", false).is_err());
        assert!(
            grid.open_tab(g1, "src/main.rs", "main\u{202E}rs", false)
                .is_err()
        );
        assert!(
            grid.open_tab(g1, "src/main.rs", "main\u{E0041}.rs", false)
                .is_err()
        );
        assert!(
            grid.open_tab(g1, "a".repeat(MAX_TAB_PATH_BYTES + 1), "a.rs", false)
                .is_err()
        );
        assert!(
            grid.open_tab(g1, "src/a.rs", "t".repeat(MAX_TAB_TITLE_BYTES + 1), false)
                .is_err()
        );
        assert!(grid.open_tab(g1, "src/lib.rs", "lib.rs", false).is_ok());

        let mut layouts = NamedLayoutRegistry::default();
        let mk_layout = |name: String| NamedLayout {
            name,
            primary_sidebar: true,
            secondary_sidebar: false,
            bottom_panel: true,
            bottom_tab: BottomPanelTab::Terminal,
            centered: false,
            group_count: 1,
        };
        assert!(layouts.save(mk_layout("   ".to_owned())).is_err());
        assert!(layouts.save(mk_layout(" padded ".to_owned())).is_err());
        assert!(
            layouts
                .save(mk_layout("bad\u{200B}name".to_owned()))
                .is_err()
        );
        assert!(layouts.save(mk_layout("bad\u{E0001}".to_owned())).is_err());
        assert!(
            layouts
                .save(mk_layout("x".repeat(MAX_LAYOUT_NAME_BYTES + 1)))
                .is_err()
        );
        assert!(layouts.save(mk_layout("coding".to_owned())).is_ok());
    }
}
