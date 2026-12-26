//! Fuzzy Command Palette and Action Registry (`FF-148`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero `gpui`, and `wasm32`-clean.

use crate::overlay::ContextKeyExpr;
use srx_editor::score_fuzzy;
use std::collections::BTreeSet;

/// Default maximum results returned by [`CommandPalette::search`].
pub const DEFAULT_PALETTE_LIMIT: usize = 32;

/// Maximum UTF-8 character length accepted by [`CommandPalette::search`].
pub const MAX_PALETTE_QUERY_CHARS: usize = 256;

/// Maximum total actions retained in a [`CommandPalette`] registry.
pub const MAX_PALETTE_ACTIONS: usize = 4_096;

fn is_disallowed_query_char(c: char) -> bool {
    c.is_ascii_control()
        || matches!(
            c,
            '\u{0080}'..='\u{009F}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// One command registered in the Sharbh Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEntry {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub keybinding: Option<&'static str>,
    pub when: Option<ContextKeyExpr>,
}

/// Returns the canonical built-in Zed-parity action registry.
pub fn builtin_actions() -> Vec<ActionEntry> {
    let act = |id, title, category, keybinding| ActionEntry {
        id,
        title,
        category,
        keybinding,
        when: None,
    };
    vec![
        act("editor: save", "Save Active File", "Editor", Some("Cmd+S")),
        act("editor: undo", "Undo Last Edit", "Editor", Some("Cmd+Z")),
        act("editor: redo", "Redo Edit", "Editor", Some("Cmd+Shift+Z")),
        act(
            "editor: toggle fold",
            "Toggle Code Fold at Cursor",
            "Editor",
            Some("Cmd+Alt+["),
        ),
        act("editor: fold all", "Fold All Blocks", "Editor", None),
        act("editor: unfold all", "Unfold All Blocks", "Editor", None),
        act(
            "editor: format",
            "Format Document",
            "Editor",
            Some("Cmd+Shift+I"),
        ),
        act("editor: find", "Find in File", "Editor", Some("Cmd+F")),
        act("editor: goto line", "Go to Line", "Editor", Some("Ctrl+G")),
        act(
            "editor: toggle vim mode",
            "Toggle Vim Keymap Mode",
            "Editor",
            None,
        ),
        act(
            "editor: toggle helix mode",
            "Toggle Helix Keymap Mode",
            "Editor",
            None,
        ),
        act(
            "editor: toggle cua mode",
            "Switch to CUA Keymap Mode",
            "Editor",
            None,
        ),
        act(
            "workspace: split right",
            "Split Pane Right",
            "Workspace",
            Some("Cmd+\\"),
        ),
        act(
            "workspace: split down",
            "Split Pane Down",
            "Workspace",
            Some("Cmd+Shift+\\"),
        ),
        act(
            "workspace: close pane",
            "Close Active Pane",
            "Workspace",
            None,
        ),
        act(
            "workspace: close tab",
            "Close Active Tab",
            "Workspace",
            Some("Cmd+W"),
        ),
        act(
            "workspace: toggle zoom",
            "Toggle Pane Zoom",
            "Workspace",
            Some("Cmd+Shift+M"),
        ),
        act(
            "workspace: toggle left dock",
            "Toggle Left Dock",
            "Workspace",
            Some("Cmd+B"),
        ),
        act(
            "workspace: toggle right dock",
            "Toggle Right Dock",
            "Workspace",
            Some("Cmd+Shift+B"),
        ),
        act(
            "workspace: toggle bottom dock",
            "Toggle Bottom Dock",
            "Workspace",
            Some("Cmd+J"),
        ),
        act(
            "workspace: project search",
            "Project Find and Replace",
            "Workspace",
            Some("Cmd+Shift+F"),
        ),
        act(
            "workspace: quick open",
            "Quick Open File",
            "Workspace",
            Some("Cmd+P"),
        ),
        act(
            "workspace: open settings",
            "Open Settings",
            "Workspace",
            Some("Cmd+,"),
        ),
        act(
            "tabs: switch mru",
            "Switch to Previous MRU Tab",
            "Tabs",
            Some("Ctrl+Tab"),
        ),
        act("tabs: next", "Next Tab", "Tabs", Some("Ctrl+PageDown")),
        act("tabs: prev", "Previous Tab", "Tabs", Some("Ctrl+PageUp")),
        act(
            "lsp: goto definition",
            "Go to Definition",
            "LSP",
            Some("F12"),
        ),
        act(
            "lsp: find references",
            "Find All References",
            "LSP",
            Some("Shift+F12"),
        ),
        act("lsp: rename symbol", "Rename Symbol", "LSP", Some("F2")),
        act(
            "lsp: code actions",
            "Show Code Actions",
            "LSP",
            Some("Cmd+."),
        ),
        act(
            "lsp: show outline",
            "Show Outline Panel",
            "LSP",
            Some("Cmd+Shift+O"),
        ),
        act(
            "lsp: show diagnostics",
            "Show Diagnostics Panel",
            "LSP",
            Some("Cmd+Shift+D"),
        ),
    ]
}

/// Stateful fuzzy Command Palette model.
#[derive(Debug, Clone)]
pub struct CommandPalette {
    actions: Vec<ActionEntry>,
    pub open: bool,
    pub query: String,
    pub selected_index: usize,
}

impl Default for CommandPalette {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandPalette {
    /// Creates a closed palette pre-loaded with [`builtin_actions`].
    pub fn new() -> Self {
        Self {
            actions: builtin_actions(),
            open: false,
            query: String::new(),
            selected_index: 0,
        }
    }

    /// Registers an additional action entry unless its ID is blank, duplicate, or the cap is reached.
    pub fn register(&mut self, entry: ActionEntry) {
        if entry.id.trim().is_empty() || self.actions.len() >= MAX_PALETTE_ACTIONS {
            return;
        }
        if !self.actions.iter().any(|a| a.id == entry.id) {
            self.actions.push(entry);
        }
    }

    /// Opens the palette and resets the query and selection.
    pub fn open_palette(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected_index = 0;
    }

    /// Closes the palette and clears query text.
    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.selected_index = 0;
    }

    /// Returns all registered actions.
    pub fn actions(&self) -> &[ActionEntry] {
        &self.actions
    }

    /// Ranks actions against `query` using `srx_editor::score_fuzzy`, filtered by `active_flags`.
    pub fn search(
        &self,
        query: &str,
        active_flags: &BTreeSet<String>,
        limit: usize,
    ) -> Vec<(&ActionEntry, i64)> {
        if limit == 0 {
            return Vec::new();
        }
        let trimmed = query.trim();
        if trimmed.chars().count() > MAX_PALETTE_QUERY_CHARS
            || trimmed.chars().any(is_disallowed_query_char)
        {
            return Vec::new();
        }
        let mut results: Vec<(&ActionEntry, i64)> = self
            .actions
            .iter()
            .filter(|a| a.when.as_ref().is_none_or(|expr| expr.eval(active_flags)))
            .filter_map(|a| {
                if trimmed.is_empty() {
                    return Some((a, 0i64));
                }
                let haystack = format!("{}: {} {}", a.category, a.title, a.id);
                score_fuzzy(trimmed, &haystack).map(|m| (a, i64::from(m.score)))
            })
            .collect();
        if !trimmed.is_empty() {
            results.sort_by(|(aa, sa), (ab, sb)| sb.cmp(sa).then_with(|| aa.id.cmp(ab.id)));
        }
        results.truncate(limit);
        results
    }

    /// Moves selection down/up within the current result length.
    pub fn move_selection(&mut self, delta: isize, result_len: usize) {
        if result_len == 0 {
            self.selected_index = 0;
            return;
        }
        let len = result_len as i128;
        let cur = self.selected_index.min(result_len - 1) as i128;
        let next = (cur + delta as i128).rem_euclid(len) as usize;
        self.selected_index = next;
    }

    /// Returns the ID of the currently highlighted action for the active query.
    pub fn selected_action_id(&self, active_flags: &BTreeSet<String>) -> Option<&'static str> {
        let hits = self.search(&self.query, active_flags, DEFAULT_PALETTE_LIMIT);
        let idx = self.selected_index.min(hits.len().saturating_sub(1));
        hits.get(idx).map(|(entry, _)| entry.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_selection_handles_extreme_isize_deltas_without_overflow() {
        let mut palette = CommandPalette::new();
        palette.selected_index = 2;
        palette.move_selection(isize::MAX, 5);
        assert!(palette.selected_index < 5);

        palette.selected_index = 0;
        palette.move_selection(isize::MIN, 5);
        assert!(palette.selected_index < 5);

        palette.move_selection(-1, 5);
        assert!(palette.selected_index < 5);

        palette.move_selection(1, 0);
        assert_eq!(palette.selected_index, 0);
    }

    #[test]
    fn search_rejects_oversized_and_control_char_queries() {
        let palette = CommandPalette::new();
        let flags = BTreeSet::new();

        let huge = "a".repeat(MAX_PALETTE_QUERY_CHARS + 1);
        assert!(
            palette
                .search(&huge, &flags, DEFAULT_PALETTE_LIMIT)
                .is_empty()
        );
        assert!(
            palette
                .search("save\x1b[31m", &flags, DEFAULT_PALETTE_LIMIT)
                .is_empty()
        );
        assert!(
            palette
                .search("save\u{202E}", &flags, DEFAULT_PALETTE_LIMIT)
                .is_empty()
        );
    }

    #[test]
    fn register_ignores_blank_action_id() {
        let mut palette = CommandPalette::new();
        let before = palette.actions().len();
        palette.register(ActionEntry {
            id: "   ",
            title: "Blank",
            category: "Test",
            keybinding: None,
            when: None,
        });
        assert_eq!(palette.actions().len(), before);
    }
}
