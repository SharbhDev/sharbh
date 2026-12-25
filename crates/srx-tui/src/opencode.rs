//! OpenCode TUI parity state: multiline composer, cursor/history, `@`/`/` autocomplete,
//! `!` shell mode, interactive pickers (all 36 JSON themes), `/btw` overlay, and scrollable diff.

use crate::theme::builtin_json_theme_slugs;

/// Interactive picker modal kind (`Ctrl+P` command palette, models, agents, themes, sessions,
/// settings, and machines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickerKind {
    CommandPalette,
    ModelPicker,
    AgentPicker,
    ThemePicker,
    SessionPicker,
    SettingsPicker,
    MachinePicker,
}

impl PickerKind {
    pub const fn title(self) -> &'static str {
        match self {
            Self::CommandPalette => "Command Palette (Ctrl+P)",
            Self::ModelPicker => "Select Model (42 Providers)",
            Self::AgentPicker => "Select Agent Mode",
            Self::ThemePicker => "Select Theme (36 JSON themes)",
            Self::SessionPicker => "Switch Session",
            Self::SettingsPicker => "Settings (14 Categories)",
            Self::MachinePicker => "Switch Machine (Local/SSH/WSL/Iroh)",
        }
    }
}

/// One selectable entry inside [`PickerModal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickerItem {
    pub id: String,
    pub label: String,
    pub detail: String,
}

/// Interactive filterable picker dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickerModal {
    pub kind: PickerKind,
    pub query: String,
    pub selected: usize,
    pub items: Vec<PickerItem>,
}

impl PickerModal {
    /// Creates a picker pre-populated with entries for `kind`.
    pub fn open(kind: PickerKind, sessions: &[String]) -> Self {
        let items = match kind {
            PickerKind::CommandPalette => vec![
                item(
                    "/btw",
                    "Side Question (/btw)",
                    "Read-only query without mutating history",
                ),
                item(
                    "/undo",
                    "Undo Last Turn",
                    "Revert the last turn via ghost commit",
                ),
                item(
                    "/compact",
                    "Compact Context",
                    "Summarize older turns (20% buffer)",
                ),
                item("/models", "Switch Model", "Pick from 42 offline providers"),
                item(
                    "/agents",
                    "Switch Agent Mode",
                    "Build / Plan / General / Explore",
                ),
                item("/themes", "Switch Theme", "All 36 WCAG JSON themes"),
                item(
                    "/sessions",
                    "Switch Session",
                    "Resume or pin a chat session",
                ),
                item(
                    "/settings",
                    "Settings Hub",
                    "14 categories: models, rules, keys, secrets",
                ),
                item(
                    "/machines",
                    "Machines",
                    "Switch Local, SSH, WSL, or Iroh host",
                ),
                item("/keybinds", "Keybinds", "View CUA / Vim / Helix shortcuts"),
                item(
                    "/diff-comments",
                    "Diff Comments",
                    "List hash-anchored review comments",
                ),
                item(
                    "/report",
                    "Report Bug / Feedback",
                    "Open secret-scrubbed report modal",
                ),
            ],
            PickerKind::ModelPicker => vec![
                item(
                    "claude-sonnet-4",
                    "Claude Sonnet 4",
                    "anthropic · 200k · tools/vision/reason",
                ),
                item("gpt-5", "GPT-5", "openai · 200k · tools/vision/reason"),
                item(
                    "gemini-2.5-pro",
                    "Gemini 2.5 Pro",
                    "google · 1M · tools/vision/reason",
                ),
                item("deepseek-r1", "DeepSeek R1", "deepseek · 128k · reasoning"),
                item(
                    "qwen3-coder-plus",
                    "Qwen3 Coder Plus",
                    "qwen · 262k · tools/reason",
                ),
                item(
                    "zen-auto",
                    "OpenCode Zen Auto",
                    "opencode-zen · router · tools/vision/reason",
                ),
                item(
                    "go-fast",
                    "OpenCode Go Fast",
                    "opencode-go · router · tools/reason",
                ),
                item(
                    "gateway-default",
                    "Policy Gateway",
                    "gateway · enterprise · Cedar-gated",
                ),
                item(
                    "qwen2.5-coder:7b",
                    "Qwen2.5 Coder 7B",
                    "ollama · local · 32k",
                ),
                item("local-gguf", "Local GGUF", "llama-cpp · airgap · 32k"),
            ],
            PickerKind::AgentPicker => vec![
                item("Build", "Build", "Full read/write/edit workspace tools"),
                item("Plan", "Plan", "Read-only proposal mode (Cedar inv-9)"),
                item("General", "General", "Balanced multi-step reasoning"),
                item("Explore", "Explore", "Read-only fast search and mapping"),
            ],
            PickerKind::ThemePicker => builtin_json_theme_slugs()
                .iter()
                .map(|slug| item(slug, slug, "WCAG JSON theme"))
                .collect(),
            PickerKind::SessionPicker => sessions
                .iter()
                .map(|s| item(s, s, "Resume session"))
                .collect(),
            PickerKind::SettingsPicker => vec![
                item("general", "General", "Locale and startup defaults"),
                item("appearance", "Appearance", "36 JSON + 10 Sharbh themes"),
                item("providers", "Providers", "42 offline providers"),
                item("models", "Models", "Effort, favorites, 20% buffer"),
                item("agents", "Agents", "Build / Plan / General / Explore"),
                item("permissions", "Permissions", "Ordered rules + Cedar policy"),
                item("timeline", "Timeline", "Two-phase revert and thinking"),
                item("shortcuts", "Shortcuts", "CUA / Vim / Helix bindings"),
                item("servers", "Servers", "Local, SSH, WSL, Iroh hosts"),
                item("worktrees", "Worktrees", "2 MiB shadow-Git snapshot cap"),
                item("mcp", "MCP", "StreamableHTTP, stdio, WASI 0.3"),
                item("notifications", "Notifications", "E2EE push and voice gate"),
                item("secrets", "Secrets", "OS keyring only (zero plaintext)"),
                item("about", "About", "Version and offline diagnostics"),
            ],
            PickerKind::MachinePicker => {
                if sessions.is_empty() {
                    vec![item(
                        "local",
                        "Local srxd",
                        "Owner-only Unix socket (default)",
                    )]
                } else {
                    sessions
                        .iter()
                        .map(|m| item(m, m, "Configured remote machine"))
                        .collect()
                }
            }
        };
        Self {
            kind,
            query: String::new(),
            selected: 0,
            items,
        }
    }

    /// Returns items matching the current filter query.
    pub fn filtered(&self) -> Vec<&PickerItem> {
        let q = self.query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.items.iter().collect();
        }
        self.items
            .iter()
            .filter(|it| {
                it.id.to_ascii_lowercase().contains(&q)
                    || it.label.to_ascii_lowercase().contains(&q)
                    || it.detail.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Moves selection downward safely.
    pub fn select_next(&mut self) {
        let len = self.filtered().len();
        if len == 0 {
            self.selected = 0;
        } else {
            let cur = self.selected.min(len - 1);
            self.selected = (cur + 1) % len;
        }
    }

    /// Moves selection upward safely.
    pub fn select_prev(&mut self) {
        let len = self.filtered().len();
        if len == 0 {
            self.selected = 0;
        } else {
            let cur = self.selected.min(len - 1);
            self.selected = (cur + len - 1) % len;
        }
    }

    /// Returns the currently highlighted item ID (clamped to filtered results).
    pub fn confirm(&self) -> Option<String> {
        let items = self.filtered();
        if items.is_empty() {
            return None;
        }
        let idx = self.selected.min(items.len() - 1);
        items.get(idx).map(|it| it.id.clone())
    }
}

fn item(id: &str, label: &str, detail: &str) -> PickerItem {
    PickerItem {
        id: id.to_owned(),
        label: label.to_owned(),
        detail: detail.to_owned(),
    }
}

/// Multiline prompt composer with UTF-8 char cursor, history, and `!` shell mode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultilineComposer {
    pub text: String,
    pub cursor_char: usize,
    pub history: Vec<String>,
    pub history_idx: Option<usize>,
    pub shell_mode: bool,
}

/// Maximum byte length accepted inside [`MultilineComposer`].
pub const MAX_COMPOSER_BYTES: usize = 64 * 1024;

const fn is_invisible_format(ch: char) -> bool {
    matches!(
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
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

impl MultilineComposer {
    /// Inserts a character at the current UTF-8 character cursor, ignoring unsafe controls.
    pub fn insert_char(&mut self, c: char) {
        if (c.is_control() && !matches!(c, '\n' | '\t')) || is_invisible_format(c) {
            return;
        }
        if self.text.len().saturating_add(c.len_utf8()) > MAX_COMPOSER_BYTES {
            return;
        }
        let char_len = self.text.chars().count();
        self.cursor_char = self.cursor_char.min(char_len);
        let byte_idx = self.char_to_byte(self.cursor_char);
        self.text.insert(byte_idx, c);
        self.cursor_char += 1;
        self.shell_mode = self.text.starts_with('!');
    }

    /// Deletes the character immediately before the cursor.
    pub fn backspace(&mut self) {
        let char_len = self.text.chars().count();
        self.cursor_char = self.cursor_char.min(char_len);
        if self.cursor_char == 0 {
            return;
        }
        let end = self.char_to_byte(self.cursor_char);
        let start = self.char_to_byte(self.cursor_char - 1);
        self.text.replace_range(start..end, "");
        self.cursor_char -= 1;
        self.shell_mode = self.text.starts_with('!');
    }

    pub fn move_left(&mut self) {
        self.cursor_char = self.cursor_char.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.text.chars().count();
        if self.cursor_char < len {
            self.cursor_char += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor_char = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor_char = self.text.chars().count();
    }

    /// Navigates backward in prompt history.
    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next = match self.history_idx {
            None => self.history.len() - 1,
            Some(i) => i.saturating_sub(1),
        };
        self.history_idx = Some(next);
        self.text = self.history[next].clone();
        self.cursor_char = self.text.chars().count();
    }

    /// Navigates forward in prompt history.
    pub fn history_next(&mut self) {
        let Some(i) = self.history_idx else {
            return;
        };
        if i + 1 >= self.history.len() {
            self.history_idx = None;
            self.text.clear();
            self.cursor_char = 0;
        } else {
            self.history_idx = Some(i + 1);
            self.text = self.history[i + 1].clone();
            self.cursor_char = self.text.chars().count();
        }
    }

    /// Commits current buffer to history and clears it.
    pub fn take_submit(&mut self) -> Option<String> {
        let trimmed = self.text.trim().to_owned();
        self.text.clear();
        self.cursor_char = 0;
        self.history_idx = None;
        self.shell_mode = false;
        if trimmed.is_empty() {
            None
        } else {
            self.history.push(trimmed.clone());
            if self.history.len() > 200 {
                self.history.remove(0);
            }
            Some(trimmed)
        }
    }

    fn char_to_byte(&self, char_idx: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_idx)
            .map_or(self.text.len(), |(b, _)| b)
    }
}

/// Ephemeral read-only `/btw` overlay state (`FF-024`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BtwOverlay {
    pub visible: bool,
    pub question: String,
    pub answer: String,
}

/// Structured elicitation / question dialog state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuestionDialog {
    pub visible: bool,
    pub question: String,
    pub options: Vec<String>,
    pub selected: usize,
}

/// Scrollable diff review state with wrap toggle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrollableDiffState {
    pub scroll_line: usize,
    pub wrap: bool,
}

impl ScrollableDiffState {
    pub fn scroll_down(&mut self, max_lines: usize) {
        if max_lines == 0 {
            self.scroll_line = 0;
        } else if self.scroll_line.saturating_add(1) < max_lines {
            self.scroll_line += 1;
        }
    }

    pub fn scroll_up(&mut self) {
        self.scroll_line = self.scroll_line.saturating_sub(1);
    }
}

/// TUI runtime preferences matching Desktop and Web settings defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiSettingsState {
    pub delivery_mode: String,
    pub reasoning_effort: String,
    pub compaction_buffer_pct: u8,
    pub diff_mode: String,
    pub show_thinking: bool,
    pub keymap_mode: String,
}

impl Default for TuiSettingsState {
    fn default() -> Self {
        Self {
            delivery_mode: "steer".to_owned(),
            reasoning_effort: "medium".to_owned(),
            compaction_buffer_pct: 20,
            diff_mode: "unified".to_owned(),
            show_thinking: false,
            keymap_mode: "cua".to_owned(),
        }
    }
}

/// Canonical slash-command help rows shared across TUI help and `/keybinds`.
pub const TUI_SLASH_HELP_ROWS: &[(&str, &str)] = &[
    ("/settings", "List 14 OpenCode settings categories"),
    ("/keybinds", "Show CUA, Vim, Helix, and palette shortcuts"),
    ("/models", "List 42 offline providers"),
    ("/sessions", "List durable chat sessions"),
    ("/pins", "Get or replace cross-surface pinned order"),
    ("/machines", "List Local, SSH, WSL, and Iroh hosts"),
    ("/delivery <steer|queue>", "Set inbox delivery mode"),
    ("/effort <low|medium|high|max>", "Set reasoning effort"),
    ("/stage-revert", "Stage shadow-Git rollback preview"),
    ("/clear-revert", "Clear staged rollback preview"),
    ("/commit-revert", "Commit staged rollback truncation"),
    ("/undo / /redo", "Undo or redo the last turn"),
    ("/compact", "Compact history (20% buffer)"),
    ("/btw <question>", "Ask a read-only side question"),
    ("/diff-comments", "Show hash-anchored review comments"),
    ("/export", "Export secret-sanitized session JSON"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picker_has_all_36_themes_and_filters() {
        let mut p = PickerModal::open(PickerKind::ThemePicker, &[]);
        assert_eq!(p.items.len(), 36);
        p.query = "sharbh".to_owned();
        assert!(!p.filtered().is_empty());
        assert!(p.confirm().is_some());
    }

    #[test]
    fn settings_and_machine_pickers_and_defaults() {
        let s = PickerModal::open(PickerKind::SettingsPicker, &[]);
        assert_eq!(s.items.len(), 14);
        let m = PickerModal::open(PickerKind::MachinePicker, &[]);
        assert_eq!(m.items.len(), 1);
        let models = PickerModal::open(PickerKind::ModelPicker, &[]);
        assert!(models.items.iter().any(|it| it.id == "zen-auto"));
        assert!(models.items.iter().any(|it| it.id == "go-fast"));
        assert!(models.items.iter().any(|it| it.id == "gateway-default"));
        let st = TuiSettingsState::default();
        assert_eq!(st.compaction_buffer_pct, 20);
        assert_eq!(st.delivery_mode, "steer");
        assert_eq!(TUI_SLASH_HELP_ROWS.len(), 16);
    }

    #[test]
    fn multiline_composer_cursor_history_and_shell_mode() {
        let mut c = MultilineComposer::default();
        c.insert_char('!');
        assert!(c.shell_mode);
        c.insert_char('l');
        c.insert_char('s');
        c.move_left();
        c.insert_char(' ');
        assert_eq!(c.text, "!l s");
        c.backspace();
        assert_eq!(c.text, "!ls");
        let submitted = c.take_submit();
        assert_eq!(submitted.as_deref(), Some("!ls"));
        c.history_prev();
        assert_eq!(c.text, "!ls");
    }

    #[test]
    fn picker_clamps_stale_selection_and_composer_tracks_shell_prefix_and_controls() {
        let mut p = PickerModal::open(PickerKind::SettingsPicker, &[]);
        p.selected = 12;
        p.query = "about".to_owned();
        assert_eq!(p.confirm().as_deref(), Some("about"));
        p.select_prev();
        assert_eq!(p.selected, 0);

        let mut c = MultilineComposer::default();
        c.insert_char('!');
        c.insert_char('x');
        c.insert_char('\x1b');
        c.insert_char('\u{202E}');
        assert_eq!(c.text, "!x");
        assert!(c.shell_mode);
        c.move_left();
        c.backspace();
        assert_eq!(c.text, "x");
        assert!(!c.shell_mode);
    }
}
