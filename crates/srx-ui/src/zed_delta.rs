//! Clean-room `K-INV-15`-compliant headless workbench state for complete Zed config/workflow
//! parity and Zed Delta (`DeltaDB`) causal provenance, virtual worktrees, `Agent Blame`,
//! line-anchored review comments, and self-hosted thread sharing (`FF-204`..`FF-207`).
//!
//! Pure data only: zero `srx-vcs`, zero `rusqlite`, zero `tokio`, zero `wasmtime`, and zero
//! proprietary `delta.dev` / `zed.dev` / `zed.industries` endpoints.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_editor::JsoncDocument;
use srx_kit::{
    ImportedZedThemeFamily, SettingScope, SurfaceError, ZedAutosave, ZedBaseKeymap, ZedCursorShape,
    ZedDebugConfig, ZedFormatOnSave, ZedKeymapBinding, ZedLayoutStyle, ZedLineHeight, ZedSettings,
    ZedShowWhitespaces, ZedSnippetCatalog, ZedSoftWrap, ZedThemeMode, import_zed_debug_jsonc,
    import_zed_keymap_jsonc, import_zed_settings_jsonc, import_zed_snippets_jsonc,
    merge_zed_settings,
};
use srx_policy::{
    LinearSecretMatcher, SecretMatcher, is_invisible_format, validate_relay_authority,
};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

/// Maximum causal provenance operations retained in the UI ring.
pub const MAX_UI_DELTA_OPS: usize = 2_048;
/// Maximum virtual worktrees tracked in the UI workbench.
pub const MAX_UI_VIRTUAL_WORKTREES: usize = 128;
/// Maximum anchored review comments retained in the UI workbench.
pub const MAX_UI_ANCHORED_COMMENTS: usize = 1_024;
/// Maximum bytes read from any single passive `.zed/*.json` config file.
const MAX_ZED_FILE_BYTES: u64 = 512 * 1024;

const DEFAULT_PLAYER_COLORS: &[&str] = &[
    "#58a6ff", "#3fb950", "#d29922", "#f778ba", "#a371f7", "#39c5cf",
];

fn validate_delta_rel_path(path: &str) -> Result<(), SurfaceError> {
    if path.is_empty()
        || path.len() > 1_024
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || path
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(SurfaceError::Platform("invalid Delta file path".to_owned()));
    }
    Ok(())
}

fn scrub_text(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    for c in raw.chars() {
        if is_invisible_format(c) || c.is_control() {
            continue;
        }
        cleaned.push(c);
    }
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn read_regular_file_capped(path: &Path) -> Option<String> {
    let pre_meta = fs::symlink_metadata(path).ok()?;
    if pre_meta.file_type().is_symlink()
        || !pre_meta.file_type().is_file()
        || pre_meta.len() > MAX_ZED_FILE_BYTES
    {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > MAX_ZED_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return None;
        }
    }
    let mut buf = Vec::new();
    file.take(MAX_ZED_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_ZED_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Author identity recorded on a [`UiDeltaOp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiDeltaAuthor {
    Human(String),
    Agent {
        model: String,
        profile: String,
        acp_source: Option<String>,
    },
}

impl UiDeltaAuthor {
    /// Short display label used in EOL `Agent Blame` annotations.
    pub fn short_label(&self) -> String {
        match self {
            Self::Human(actor) => actor.clone(),
            Self::Agent {
                model,
                profile,
                acp_source,
            } => {
                if let Some(src) = acp_source {
                    format!("{src}/{profile}")
                } else {
                    format!("{model}/{profile}")
                }
            }
        }
    }
}

/// One immutable UI provenance operation tracked by [`ZedDeltaWorkbench`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiDeltaOp {
    pub op_id: u64,
    pub parent_op_id: Option<u64>,
    pub thread_id: String,
    pub turn_id: u64,
    pub worktree_id: String,
    pub author: UiDeltaAuthor,
    pub change_id_hex: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub summary: String,
}

/// Lightweight virtual worktree pointer for Delta thread isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiVirtualWorktree {
    pub id: String,
    pub name: String,
    pub base_op_id: u64,
    pub head_op_id: u64,
    pub thread_id: String,
}

/// Line-anchored multiplayer review comment that remaps cleanly across edits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiAnchoredComment {
    pub id: u64,
    pub thread_id: String,
    pub file_path: String,
    pub line_1based: usize,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Passive Zed task record loaded from `.zed/tasks.json` (trust-gated before execution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiZedTaskRecord {
    pub label: String,
    pub command: String,
    pub args: Vec<String>,
    pub requires_trust: bool,
}

/// `K-INV-15`-compliant workbench state uniting Zed configs/workflows and Zed Delta provenance.
#[derive(Debug, Clone)]
pub struct ZedDeltaWorkbench {
    pub settings: ZedSettings,
    pub keymap_bindings: Vec<ZedKeymapBinding>,
    pub debug_configs: Vec<ZedDebugConfig>,
    pub snippets: ZedSnippetCatalog,
    pub imported_theme: Option<ImportedZedThemeFamily>,
    pub tasks: Vec<UiZedTaskRecord>,
    pub last_task_label: Option<String>,
    pub last_debug_label: Option<String>,
    pub workspace_trusted: bool,
    pub active_thread_id: String,
    pub active_worktree_id: String,
    pub show_agent_blame: bool,
    pub embedded_preview_open: bool,
    pub embedded_preview_url: Option<String>,
    pub last_share_link: Option<String>,
    pub ignored_unsafe_keys: Vec<String>,
    next_op_id: u64,
    next_vwt_seq: u64,
    next_comment_id: u64,
    ops: VecDeque<UiDeltaOp>,
    worktrees: BTreeMap<String, UiVirtualWorktree>,
    comments: Vec<UiAnchoredComment>,
}

impl Default for ZedDeltaWorkbench {
    fn default() -> Self {
        let mut worktrees = BTreeMap::new();
        worktrees.insert(
            "vwt-main".to_owned(),
            UiVirtualWorktree {
                id: "vwt-main".to_owned(),
                name: "main".to_owned(),
                base_op_id: 0,
                head_op_id: 0,
                thread_id: "thread-main".to_owned(),
            },
        );
        Self {
            settings: ZedSettings::default(),
            keymap_bindings: Vec::new(),
            debug_configs: Vec::new(),
            snippets: ZedSnippetCatalog::default(),
            imported_theme: None,
            tasks: Vec::new(),
            last_task_label: None,
            last_debug_label: None,
            workspace_trusted: false,
            active_thread_id: "thread-main".to_owned(),
            active_worktree_id: "vwt-main".to_owned(),
            show_agent_blame: false,
            embedded_preview_open: false,
            embedded_preview_url: None,
            last_share_link: None,
            ignored_unsafe_keys: Vec::new(),
            next_op_id: 1,
            next_vwt_seq: 1,
            next_comment_id: 1,
            ops: VecDeque::new(),
            worktrees,
            comments: Vec::new(),
        }
    }
}

fn collect_workspace_theme_or_density_keys(raw: &str) -> Vec<String> {
    if JsoncDocument::parse(raw).is_err() {
        return Vec::new();
    }
    let Ok(stripped) = JsoncDocument::strip_comments(raw) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&stripped) else {
        return Vec::new();
    };
    let Some(map) = val.as_object() else {
        return Vec::new();
    };
    let mut blocked = Vec::new();
    for (key, value) in map {
        let lower = key.to_ascii_lowercase();
        let is_top_blocked = matches!(
            lower.as_str(),
            "theme"
                | "icon_theme"
                | "experimental_theme_overrides"
                | "ui_density"
                | "density"
                | "workbench.colortheme"
                | "workbench.preferreddarkcolortheme"
                | "workbench.preferredlightcolortheme"
                | "workbench.icontheme"
        ) || lower.starts_with("theme.")
            || lower.starts_with("surface.");
        if is_top_blocked {
            blocked.push(key.clone());
            continue;
        }
        if lower == "surface"
            && let Some(obj) = value.as_object()
        {
            for sub in obj.keys() {
                let sub_lower = sub.to_ascii_lowercase();
                if matches!(
                    sub_lower.as_str(),
                    "density" | "profile" | "level_pct" | "backdrop_mode"
                ) {
                    blocked.push(format!("{key}.{sub}"));
                }
            }
        }
    }
    blocked
}

impl ZedDeltaWorkbench {
    /// Returns immutable recorded operations in append order.
    pub fn ops(&self) -> &VecDeque<UiDeltaOp> {
        &self.ops
    }

    /// Returns registered virtual worktrees.
    pub fn worktrees(&self) -> &BTreeMap<String, UiVirtualWorktree> {
        &self.worktrees
    }

    /// Returns all anchored review comments.
    pub fn comments(&self) -> &[UiAnchoredComment] {
        &self.comments
    }

    /// Passively loads regular non-symlink `.zed/*.json` config files from `root/.zed/`.
    ///
    /// Executes zero scripts, strips workspace-scoped theme/density keys (`INV-SURF-02`),
    /// and merges with tighten-only workspace semantics.
    pub fn load_workspace_zed_configs(&mut self, root: &Path) -> usize {
        let zed_dir = root.join(".zed");
        let Ok(meta) = fs::symlink_metadata(&zed_dir) else {
            return 0;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return 0;
        }
        let mut loaded = 0usize;

        if let Some(raw) = read_regular_file_capped(&zed_dir.join("settings.json"))
            && let Ok(imported) = import_zed_settings_jsonc(&raw, SettingScope::Workspace)
        {
            let prev_theme = self.settings.theme.clone();
            let stripped = collect_workspace_theme_or_density_keys(&raw);
            self.ignored_unsafe_keys
                .extend(imported.ignored_unsafe_keys);
            for key in stripped {
                if !self.ignored_unsafe_keys.contains(&key) {
                    self.ignored_unsafe_keys.push(key);
                }
            }
            self.settings =
                merge_zed_settings(&self.settings, &imported.settings, self.workspace_trusted);
            // Workspace configs may never override user-global theme settings (`INV-SURF-02`).
            self.settings.theme = prev_theme;
            loaded += 1;
        }

        if let Some(raw) = read_regular_file_capped(&zed_dir.join("keymap.json"))
            && let Ok(bindings) = import_zed_keymap_jsonc(&raw)
        {
            self.keymap_bindings = bindings;
            loaded += 1;
        }

        if let Some(raw) = read_regular_file_capped(&zed_dir.join("debug.json"))
            && let Ok(dbg) = import_zed_debug_jsonc(&raw)
        {
            self.ignored_unsafe_keys.extend(dbg.ignored_unsafe_keys);
            self.debug_configs = dbg.configs;
            loaded += 1;
        }

        if let Some(raw) = read_regular_file_capped(&zed_dir.join("snippets.json"))
            && let Ok(cat) = import_zed_snippets_jsonc(&raw)
        {
            self.snippets = cat;
            loaded += 1;
        }

        if let Some(raw) = read_regular_file_capped(&zed_dir.join("tasks.json"))
            && let Ok(tasks) = parse_passive_zed_tasks(&raw)
        {
            self.tasks = tasks;
            loaded += 1;
        }

        loaded
    }

    /// Toggles relative line numbers (blocked in TV kiosk mode).
    pub fn toggle_relative_line_numbers(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.relative_line_numbers = !self.settings.relative_line_numbers;
        Ok(self.settings.relative_line_numbers)
    }

    /// Toggles inline Delta `Agent Blame` end-of-line annotations.
    pub fn toggle_inline_blame(&mut self) -> bool {
        self.show_agent_blame = !self.show_agent_blame;
        self.settings.inline_blame_enabled = self.show_agent_blame;
        self.show_agent_blame
    }

    /// Toggles between `Classic` IDE and `AgenticDelta` thread-first layout style.
    pub fn toggle_layout_style(&mut self) -> ZedLayoutStyle {
        self.settings.layout_style = self.settings.layout_style.toggle();
        self.settings.layout_style
    }

    /// Toggles the Zed / Zed-Delta file-tree project panel between `Right` (default) and `Left`.
    pub fn toggle_project_panel_dock(
        &mut self,
        kiosk_tv: bool,
    ) -> Result<srx_kit::ZedDockPosition, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.project_panel_dock = self.settings.project_panel_dock.toggle();
        self.settings.agent_panel_dock = self.settings.project_panel_dock.toggle();
        Ok(self.settings.project_panel_dock)
    }

    /// Cycles the active Zed base keymap preset (blocked in TV kiosk mode).
    pub fn cycle_base_keymap(&mut self, kiosk_tv: bool) -> Result<ZedBaseKeymap, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.base_keymap = self.settings.base_keymap.cycle();
        Ok(self.settings.base_keymap)
    }

    /// Cycles `System -> Dark -> Light -> System` theme mode.
    pub fn cycle_theme_mode(&mut self) -> ZedThemeMode {
        self.settings.theme.mode = self.settings.theme.mode.cycle();
        self.settings.theme.mode
    }

    /// Cycles the active soft-wrap setting (blocked in TV kiosk mode).
    pub fn cycle_soft_wrap(&mut self, kiosk_tv: bool) -> Result<ZedSoftWrap, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.soft_wrap = match self.settings.soft_wrap {
            ZedSoftWrap::None => ZedSoftWrap::EditorWidth,
            ZedSoftWrap::EditorWidth => ZedSoftWrap::PreferredLineLength,
            ZedSoftWrap::PreferredLineLength => ZedSoftWrap::Bounded,
            ZedSoftWrap::Bounded => ZedSoftWrap::None,
        };
        Ok(self.settings.soft_wrap)
    }

    /// Cycles the active autosave policy (blocked in TV kiosk mode).
    pub fn cycle_autosave(&mut self, kiosk_tv: bool) -> Result<ZedAutosave, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.autosave = match self.settings.autosave {
            ZedAutosave::Off => ZedAutosave::OnFocusChange,
            ZedAutosave::OnFocusChange => ZedAutosave::OnWindowChange,
            ZedAutosave::OnWindowChange => ZedAutosave::AfterDelayMs(1_000),
            ZedAutosave::AfterDelayMs(_) => ZedAutosave::Off,
        };
        Ok(self.settings.autosave)
    }

    /// Cycles the active format-on-save policy (blocked in TV kiosk mode).
    pub fn cycle_format_on_save(
        &mut self,
        kiosk_tv: bool,
    ) -> Result<ZedFormatOnSave, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.format_on_save = match self.settings.format_on_save {
            ZedFormatOnSave::On => ZedFormatOnSave::LanguageServer,
            ZedFormatOnSave::LanguageServer => ZedFormatOnSave::Prettier,
            ZedFormatOnSave::Prettier => ZedFormatOnSave::Off,
            ZedFormatOnSave::Off => ZedFormatOnSave::On,
        };
        Ok(self.settings.format_on_save)
    }

    /// Cycles the active whitespace visibility setting (blocked in TV kiosk mode).
    pub fn cycle_show_whitespaces(
        &mut self,
        kiosk_tv: bool,
    ) -> Result<ZedShowWhitespaces, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.show_whitespaces = match self.settings.show_whitespaces {
            ZedShowWhitespaces::Selection => ZedShowWhitespaces::Trailing,
            ZedShowWhitespaces::Trailing => ZedShowWhitespaces::Boundary,
            ZedShowWhitespaces::Boundary => ZedShowWhitespaces::All,
            ZedShowWhitespaces::All => ZedShowWhitespaces::None,
            ZedShowWhitespaces::None => ZedShowWhitespaces::Selection,
        };
        Ok(self.settings.show_whitespaces)
    }

    /// Sets the active editor `tab_size` within `1..=16` (blocked in TV kiosk mode).
    pub fn set_tab_size(&mut self, tab_size: usize, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !(1..=16).contains(&tab_size) {
            return Err(SurfaceError::Platform(
                "tab_size must be between 1 and 16".to_owned(),
            ));
        }
        self.settings.tab_size = tab_size;
        Ok(tab_size)
    }

    /// Cycles the active editor cursor shape (blocked in TV kiosk mode).
    pub fn cycle_cursor_shape(&mut self, kiosk_tv: bool) -> Result<ZedCursorShape, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.cursor_shape = match self.settings.cursor_shape {
            ZedCursorShape::Bar => ZedCursorShape::Block,
            ZedCursorShape::Block => ZedCursorShape::Underline,
            ZedCursorShape::Underline => ZedCursorShape::Hollow,
            ZedCursorShape::Hollow => ZedCursorShape::Bar,
        };
        Ok(self.settings.cursor_shape)
    }

    /// Cycles the active editor line height (blocked in TV kiosk mode).
    pub fn cycle_line_height(&mut self, kiosk_tv: bool) -> Result<ZedLineHeight, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.buffer_line_height = match self.settings.buffer_line_height {
            ZedLineHeight::Comfortable => ZedLineHeight::Standard,
            ZedLineHeight::Standard => ZedLineHeight::CustomHundredths(180),
            ZedLineHeight::CustomHundredths(_) => ZedLineHeight::Comfortable,
        };
        Ok(self.settings.buffer_line_height)
    }

    /// Toggles hard tabs (blocked in TV kiosk mode).
    pub fn toggle_hard_tabs(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.hard_tabs = !self.settings.hard_tabs;
        Ok(self.settings.hard_tabs)
    }

    /// Toggles git gutter indicators (blocked in TV kiosk mode).
    pub fn toggle_git_gutter(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.git_gutter = !self.settings.git_gutter;
        Ok(self.settings.git_gutter)
    }

    /// Toggles indent guides (blocked in TV kiosk mode).
    pub fn toggle_indent_guides(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.indent_guides_enabled = !self.settings.indent_guides_enabled;
        Ok(self.settings.indent_guides_enabled)
    }

    /// Toggles inlay hints (blocked in TV kiosk mode).
    pub fn toggle_inlay_hints(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.settings.inlay_hints_enabled = !self.settings.inlay_hints_enabled;
        Ok(self.settings.inlay_hints_enabled)
    }

    /// Sets the active editor `buffer_font_size` within `8..=36` (blocked in TV kiosk mode).
    pub fn set_buffer_font_size(&mut self, pt: u16, kiosk_tv: bool) -> Result<u16, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !(8..=36).contains(&pt) {
            return Err(SurfaceError::Platform(
                "buffer_font_size must be between 8 and 36".to_owned(),
            ));
        }
        self.settings.buffer_font_size = pt;
        Ok(pt)
    }

    /// Records an immutable edit operation, advances the active virtual worktree,
    /// and shifts anchored review comments on `file_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_edit_op(
        &mut self,
        author: UiDeltaAuthor,
        file_path: &str,
        line_start: usize,
        line_end: usize,
        line_delta: isize,
        summary: &str,
        kiosk_tv: bool,
    ) -> Result<u64, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        validate_delta_rel_path(file_path)?;
        let op_id = self.next_op_id;
        self.next_op_id = self.next_op_id.saturating_add(1);
        let parent_op_id = self
            .worktrees
            .get(&self.active_worktree_id)
            .map(|wt| wt.head_op_id)
            .filter(|&id| id > 0);
        let change_id_hex = format!("chg-{op_id:08x}");
        let start = line_start.max(1);
        let end = line_end.max(start);

        if self.ops.len() >= MAX_UI_DELTA_OPS {
            self.ops.pop_front();
        }
        self.ops.push_back(UiDeltaOp {
            op_id,
            parent_op_id,
            thread_id: self.active_thread_id.clone(),
            turn_id: op_id,
            worktree_id: self.active_worktree_id.clone(),
            author,
            change_id_hex,
            file_path: file_path.to_owned(),
            line_start: start,
            line_end: end,
            summary: scrub_text(summary, 256),
        });

        if let Some(wt) = self.worktrees.get_mut(&self.active_worktree_id) {
            wt.head_op_id = op_id;
        }
        if line_delta != 0 {
            for c in &mut self.comments {
                if c.file_path == file_path && c.line_1based >= start {
                    let shifted = (c.line_1based as isize).saturating_add(line_delta);
                    c.line_1based = shifted.max(1) as usize;
                }
            }
        }
        Ok(op_id)
    }

    /// Returns the most recent operation attributing `file_path:line_1based`.
    pub fn agent_blame_at(&self, file_path: &str, line_1based: usize) -> Option<&UiDeltaOp> {
        self.ops.iter().rev().find(|op| {
            op.file_path == file_path && (op.line_start..=op.line_end).contains(&line_1based)
        })
    }

    /// Forks a lightweight virtual worktree from the active worktree's head operation.
    pub fn fork_virtual_worktree(
        &mut self,
        name: &str,
        kiosk_tv: bool,
    ) -> Result<String, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.worktrees.len() >= MAX_UI_VIRTUAL_WORKTREES {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("virtual worktree limit ({MAX_UI_VIRTUAL_WORKTREES}) reached"),
            });
        }
        let clean = scrub_text(name, 64);
        if clean.is_empty() {
            return Err(SurfaceError::Platform(
                "virtual worktree name is empty".to_owned(),
            ));
        }
        let base_op_id = self
            .worktrees
            .get(&self.active_worktree_id)
            .map(|wt| wt.head_op_id)
            .unwrap_or(0);
        self.next_vwt_seq = self.next_vwt_seq.saturating_add(1);
        let id = format!("vwt-{}", self.next_vwt_seq);
        let thread_id = format!("thread-{}", self.next_vwt_seq);
        self.worktrees.insert(
            id.clone(),
            UiVirtualWorktree {
                id: id.clone(),
                name: clean,
                base_op_id,
                head_op_id: base_op_id,
                thread_id: thread_id.clone(),
            },
        );
        self.active_worktree_id = id.clone();
        self.active_thread_id = thread_id;
        Ok(id)
    }

    /// Switches the active virtual worktree to an existing `id`.
    pub fn switch_virtual_worktree(
        &mut self,
        id: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let thread_id = self
            .worktrees
            .get(id)
            .map(|wt| wt.thread_id.clone())
            .ok_or_else(|| SurfaceError::Platform(format!("unknown virtual worktree: {id}")))?;
        self.active_worktree_id = id.to_owned();
        self.active_thread_id = thread_id;
        Ok(())
    }

    /// Rewinds the active virtual worktree's head pointer while preserving immutable `ops`.
    pub fn rewind_active_worktree(
        &mut self,
        target_op_id: u64,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if target_op_id != 0 && !self.ops.iter().any(|op| op.op_id == target_op_id) {
            return Err(SurfaceError::Platform(format!(
                "unknown rewind target op #{target_op_id}"
            )));
        }
        let wt = self
            .worktrees
            .get_mut(&self.active_worktree_id)
            .ok_or_else(|| SurfaceError::Platform("active virtual worktree missing".to_owned()))?;
        wt.head_op_id = target_op_id;
        Ok(())
    }

    /// Deletes a non-main virtual worktree, switching back to `vwt-main` if it was active.
    pub fn delete_virtual_worktree(
        &mut self,
        id: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if id == "vwt-main" {
            return Err(SurfaceError::Platform(
                "cannot delete the primary virtual worktree (vwt-main)".to_owned(),
            ));
        }
        if !self.worktrees.contains_key(id) {
            return Err(SurfaceError::Platform(format!(
                "unknown virtual worktree: {id}"
            )));
        }
        let fallback_thread = if self.active_worktree_id == id {
            Some(
                self.worktrees
                    .get("vwt-main")
                    .map(|wt| wt.thread_id.clone())
                    .ok_or_else(|| {
                        SurfaceError::Platform("primary virtual worktree missing".to_owned())
                    })?,
            )
        } else {
            None
        };
        self.worktrees.remove(id);
        if let Some(thread_id) = fallback_thread {
            self.active_worktree_id = "vwt-main".to_owned();
            self.active_thread_id = thread_id;
        }
        Ok(())
    }

    /// Adds a line-anchored review comment on `file_path:line_1based`.
    pub fn add_comment(
        &mut self,
        file_path: &str,
        line_1based: usize,
        author: &str,
        body: &str,
        kiosk_tv: bool,
    ) -> Result<u64, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.comments.len() >= MAX_UI_ANCHORED_COMMENTS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("anchored comment limit ({MAX_UI_ANCHORED_COMMENTS}) reached"),
            });
        }
        if line_1based == 0 {
            return Err(SurfaceError::Platform("invalid comment anchor".to_owned()));
        }
        validate_delta_rel_path(file_path)?;
        let id = self.next_comment_id;
        self.next_comment_id = self.next_comment_id.saturating_add(1);
        self.comments.push(UiAnchoredComment {
            id,
            thread_id: self.active_thread_id.clone(),
            file_path: file_path.to_owned(),
            line_1based,
            author: scrub_text(author, 64),
            body: scrub_text(body, 256),
            resolved: false,
        });
        Ok(id)
    }

    /// Marks an anchored review comment resolved or unresolved.
    pub fn resolve_comment(
        &mut self,
        comment_id: u64,
        resolved: bool,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let c = self
            .comments
            .iter_mut()
            .find(|c| c.id == comment_id)
            .ok_or_else(|| SurfaceError::Platform(format!("comment #{comment_id} not found")))?;
        c.resolved = resolved;
        Ok(())
    }

    /// Reopens a resolved anchored review comment.
    pub fn reopen_comment(&mut self, comment_id: u64, kiosk_tv: bool) -> Result<(), SurfaceError> {
        self.resolve_comment(comment_id, false, kiosk_tv)
    }

    /// Returns all anchored comments for `file_path`.
    pub fn comments_for_file(&self, file_path: &str) -> Vec<&UiAnchoredComment> {
        self.comments
            .iter()
            .filter(|c| c.file_path == file_path)
            .collect()
    }

    /// Returns open (unresolved) anchored comments for the active Delta thread.
    pub fn open_comments_for_active_thread(&self) -> Vec<&UiAnchoredComment> {
        self.comments
            .iter()
            .filter(|c| c.thread_id == self.active_thread_id && !c.resolved)
            .collect()
    }

    /// Returns resolved anchored comments for the active Delta thread.
    pub fn resolved_comments_for_active_thread(&self) -> Vec<&UiAnchoredComment> {
        self.comments
            .iter()
            .filter(|c| c.thread_id == self.active_thread_id && c.resolved)
            .collect()
    }

    /// Returns up to `limit` most recent provenance ops for the active Delta thread.
    pub fn recent_ops_for_active_thread(&self, limit: usize) -> Vec<&UiDeltaOp> {
        self.ops
            .iter()
            .rev()
            .filter(|op| op.thread_id == self.active_thread_id)
            .take(limit)
            .collect()
    }

    /// Generates a self-hosted `srx://thread/...` share link, refusing cloud and SSRF endpoints.
    pub fn build_share_link(
        &mut self,
        relay_url: &str,
        kiosk_tv: bool,
    ) -> Result<String, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let validated = validate_relay_authority(relay_url.trim())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let link = format!(
            "srx://thread/{}?relay={}",
            self.active_thread_id, validated.canonical_url
        );
        self.last_share_link = Some(link.clone());
        Ok(link)
    }

    /// Toggles the `PreviewUrlGuard`-validated embedded preview tab (`INV-GUI-07`).
    pub fn toggle_embedded_preview(
        &mut self,
        url: Option<&str>,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(raw) = url {
            let validated = crate::security::PreviewUrlGuard::new().validate(raw.trim())?;
            self.embedded_preview_url = Some(validated);
            self.embedded_preview_open = true;
        } else {
            self.embedded_preview_open = !self.embedded_preview_open;
        }
        Ok(self.embedded_preview_open)
    }

    /// Grants explicit workspace trust so repo tasks and debug configs may run.
    pub fn grant_workspace_trust(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.workspace_trusted = true;
        Ok(())
    }

    /// Revokes explicit workspace trust so repo tasks and debug configs are blocked.
    pub fn revoke_workspace_trust(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.workspace_trusted = false;
        Ok(())
    }

    /// Spawns a passive Zed task by label (or the first loaded task) after trust verification.
    pub fn spawn_task(
        &mut self,
        label: Option<&str>,
        kiosk_tv: bool,
    ) -> Result<String, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self.workspace_trusted {
            return Err(SurfaceError::Platform(
                "task spawn denied: workspace untrusted".to_owned(),
            ));
        }
        let chosen = match label {
            Some(l) => self
                .tasks
                .iter()
                .find(|t| t.label == l)
                .map(|t| t.label.clone())
                .ok_or_else(|| SurfaceError::Platform(format!("task not found: {l}")))?,
            None => self.tasks.first().map(|t| t.label.clone()).ok_or_else(|| {
                SurfaceError::Platform("no .zed/tasks.json tasks loaded".to_owned())
            })?,
        };
        self.last_task_label = Some(chosen.clone());
        Ok(chosen)
    }

    /// Reruns the most recently spawned task after trust verification.
    pub fn rerun_last_task(&mut self, kiosk_tv: bool) -> Result<String, SurfaceError> {
        let Some(last) = self.last_task_label.clone() else {
            if kiosk_tv {
                return Err(SurfaceError::TvKioskReadOnly);
            }
            return Err(SurfaceError::Platform(
                "no previous task to rerun".to_owned(),
            ));
        };
        self.spawn_task(Some(&last), kiosk_tv)
    }

    /// Starts a loaded `.zed/debug.json` target after trust verification.
    pub fn start_debug_config(
        &mut self,
        label: Option<&str>,
        kiosk_tv: bool,
    ) -> Result<String, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self.workspace_trusted {
            return Err(SurfaceError::Platform(
                "debug launch denied: workspace untrusted".to_owned(),
            ));
        }
        let chosen = match label {
            Some(l) => self
                .debug_configs
                .iter()
                .find(|c| c.label == l)
                .map(|c| c.label.clone())
                .ok_or_else(|| SurfaceError::Platform(format!("debug config not found: {l}")))?,
            None => self
                .debug_configs
                .first()
                .map(|c| c.label.clone())
                .ok_or_else(|| {
                    SurfaceError::Platform("no .zed/debug.json configs loaded".to_owned())
                })?,
        };
        self.last_debug_label = Some(chosen.clone());
        Ok(chosen)
    }

    /// Hydrates UI provenance, virtual worktrees, and anchored comments from a live `srxd`
    /// [`srx_proto::DeltaSnapshotResp`], preserving `K-INV-15` purity.
    pub fn apply_daemon_snapshot(&mut self, snap: &srx_proto::DeltaSnapshotResp) {
        self.active_worktree_id = scrub_text(&snap.active_worktree_id, 128);
        self.worktrees.clear();
        for wt in snap.worktrees.iter().take(MAX_UI_VIRTUAL_WORKTREES) {
            let clean_id = scrub_text(&wt.id, 128);
            self.worktrees.insert(
                clean_id.clone(),
                UiVirtualWorktree {
                    id: clean_id,
                    name: scrub_text(&wt.name, 64),
                    base_op_id: wt.base_op_id,
                    head_op_id: wt.head_op_id,
                    thread_id: scrub_text(&wt.thread_id, 128),
                },
            );
        }
        if self.worktrees.is_empty() {
            self.worktrees.insert(
                "vwt-main".to_owned(),
                UiVirtualWorktree {
                    id: "vwt-main".to_owned(),
                    name: "main".to_owned(),
                    base_op_id: 0,
                    head_op_id: 0,
                    thread_id: "thread-main".to_owned(),
                },
            );
        }
        if !self.worktrees.contains_key(&self.active_worktree_id)
            && let Some(first) = self.worktrees.keys().next().cloned()
        {
            self.active_worktree_id = first;
        }
        self.ops.clear();
        let mut max_op = 0u64;
        for op in snap.ops.iter().rev().take(MAX_UI_DELTA_OPS).rev() {
            max_op = max_op.max(op.op_id);
            let author = if op.author_kind.eq_ignore_ascii_case("human") {
                UiDeltaAuthor::Human(scrub_text(&op.author_label, 64))
            } else {
                UiDeltaAuthor::Agent {
                    model: scrub_text(&op.author_label, 64),
                    profile: "write".to_owned(),
                    acp_source: op.acp_source.as_deref().map(|s| scrub_text(s, 64)),
                }
            };
            self.ops.push_back(UiDeltaOp {
                op_id: op.op_id,
                parent_op_id: op.parent_op_ids.first().copied(),
                thread_id: scrub_text(&op.thread_id, 128),
                turn_id: op.turn_id,
                worktree_id: scrub_text(&op.worktree_id, 128),
                author,
                change_id_hex: scrub_text(&op.change_id_hex, 64),
                file_path: scrub_text(&op.file_path, 512),
                line_start: op.line_start,
                line_end: op.line_end,
                summary: scrub_text(&op.summary, 256),
            });
        }
        self.next_op_id = max_op.saturating_add(1);
        self.comments.clear();
        let mut max_comment = 0u64;
        for c in snap.comments.iter().take(MAX_UI_ANCHORED_COMMENTS) {
            max_comment = max_comment.max(c.id);
            self.comments.push(UiAnchoredComment {
                id: c.id,
                thread_id: scrub_text(&c.thread_id, 128),
                file_path: scrub_text(&c.file_path, 512),
                line_1based: c.line_1based,
                author: scrub_text(&c.author, 64),
                body: scrub_text(&c.body, 256),
                resolved: c.resolved,
            });
        }
        self.next_comment_id = max_comment.saturating_add(1);
    }

    /// Returns a deterministic hex color for multiplayer peer cursor slot `peer_index`.
    pub fn player_color_hex(&self, peer_index: usize) -> &str {
        if let Some(players) = self
            .imported_theme
            .as_ref()
            .and_then(|f| f.themes.first())
            .map(|t| &t.players)
            && !players.is_empty()
        {
            return players[peer_index % players.len()].cursor.as_str();
        }
        DEFAULT_PLAYER_COLORS[peer_index % DEFAULT_PLAYER_COLORS.len()]
    }
}

fn parse_passive_zed_tasks(raw: &str) -> Result<Vec<UiZedTaskRecord>, SurfaceError> {
    let _doc = JsoncDocument::parse(raw)
        .map_err(|e| SurfaceError::Platform(format!("invalid tasks.json JSONC: {e}")))?;
    let stripped = JsoncDocument::strip_comments(raw)
        .map_err(|e| SurfaceError::Platform(format!("failed to strip tasks.json comments: {e}")))?;
    let val: Value = serde_json::from_str(&stripped)
        .map_err(|e| SurfaceError::Platform(format!("invalid tasks.json JSON: {e}")))?;
    let Some(items) = val.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in items.iter().take(128) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(label) = obj.get("label").and_then(Value::as_str) else {
            continue;
        };
        let Some(command) = obj.get("command").and_then(Value::as_str) else {
            continue;
        };
        let args = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        out.push(UiZedTaskRecord {
            label: scrub_text(label, 96),
            command: scrub_text(command, 256),
            args,
            requires_trust: true,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_file_capped_enforces_limit_and_rejects_symlinks() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-ui-zed-delta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        let ok = dir.join("settings.json");
        fs::write(&ok, "{}").map_err(|e| e.to_string())?;
        assert_eq!(read_regular_file_capped(&ok).as_deref(), Some("{}"));

        let big = dir.join("big.json");
        fs::write(&big, vec![b' '; (MAX_ZED_FILE_BYTES as usize) + 1])
            .map_err(|e| e.to_string())?;
        assert!(read_regular_file_capped(&big).is_none());

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&ok, &link).map_err(|e| e.to_string())?;
            assert!(read_regular_file_capped(&link).is_none());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
