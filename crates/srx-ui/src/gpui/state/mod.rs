//! View state types, bounded text/diff helpers, and workbench layout persistence
//! for [`SharbhDesktopView`] (`design/reliability.md` Phase 3).

mod focus;
mod prangri_widgets;
mod prangri_widgets_extra;
mod preferences;

pub use prangri_widgets::PrangriSettingsWidgets;
pub use prangri_widgets_extra::PrangriSettingsWidgetsExtra;

use crate::gpui_app::SharbhDesktopView;
use crate::state::{
    DEFAULT_INSPECTOR_WIDTH_PX, DEFAULT_RAIL_WIDTH_PX, DEFAULT_SPLIT_RATIO,
    DEFAULT_TERMINAL_HEIGHT_PX, MAX_INSPECTOR_WIDTH_PX, MAX_RAIL_WIDTH_PX, MAX_SPLIT_RATIO,
    MAX_TERMINAL_HEIGHT_PX, MIN_INSPECTOR_WIDTH_PX, MIN_RAIL_WIDTH_PX, MIN_SPLIT_RATIO,
    MIN_TERMINAL_HEIGHT_PX, WORKBENCH_LAYOUT_V2_FILENAME, WorkbenchLayoutV1, WorkbenchLayoutV2,
    save_workbench_layout_v2,
};
use gpui::{Pixels, Rgba};
use sha2::{Digest, Sha256};
use srx_icons::theme::Rgba8;
use srx_kit::{ReviewHunkEntry, WorkspaceMode};
use srx_proto::ChangeId;
use std::collections::BTreeMap;
use std::path::Path;

/// Maximum buffered UTF-8 scrollback per PTY session (128 KiB).
pub const MAX_TERMINAL_SCROLLBACK_BYTES: usize = 128 * 1024;
/// Maximum raw unified diff bytes loaded from a worktree (256 KiB).
pub const MAX_WORKTREE_DIFF_BYTES: usize = 256 * 1024;
/// Maximum hunks parsed from a single unified diff payload.
pub const MAX_PARSED_HUNKS: usize = 512;
/// Maximum UTF-8 bytes accepted in a single interactive input buffer (`4 KiB`).
pub const MAX_INPUT_BUF_BYTES: usize = 4_096;

/// Active keyboard input target inside [`SharbhDesktopView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputTarget {
    None,
    QuickOpen,
    WorkspaceSearch,
    EditorFind,
    EditorReplace,
    EditorLine,
    EditorCanvas,
    SessionCommand,
    TerminalLive,
    ChatComposer,
    InlineCommand,
    BrowserUrl,
    SettingsSearch,
    SchedulePrompt,
    ScheduleCron,
    OcSessionSearch,
    OcTimelineFind,
    OcDiffComment,
    OcSessionRename,
    OcSessionMove,
    OcMachineAdd,
    OcAuthAdd,
    OcModelAdd,
    OrcaMailboxBody,
    OrcaTaskTitle,
    OrcaGateQuestion,
    OutlinerBlock,
    OutlinerDatalog,
    OutlinerPageSearch,
    ExplorerInline,
    RoamPlaceDraft,
    RoamThingDraft,
    RoamSearchQuery,
    RoamHandoffDraft,
    RoamCanvasDraft,
    RoamPrincipalDraft,
    ScmCommitMessage,
}

/// One file status row parsed from `git status --porcelain=v1 -z -b`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmFileStatus {
    pub path: String,
    pub index_status: char,
    pub worktree_status: char,
    pub staged: bool,
    pub untracked: bool,
}

/// Live Git Source Control sidebar state backed by `gpui/scm.rs`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScmPanelState {
    pub branch: String,
    pub staged: Vec<ScmFileStatus>,
    pub unstaged: Vec<ScmFileStatus>,
    pub commit_message: String,
    pub last_error: Option<String>,
}

/// Active left-sidebar view selected in the RSCode Activity Bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivityBarView {
    #[default]
    Explorer,
    Search,
    SourceControl,
    RunDebug,
    Testing,
    Extensions,
    Roam,
}

impl ActivityBarView {
    pub const ALL: [Self; 7] = [
        Self::Explorer,
        Self::Search,
        Self::SourceControl,
        Self::RunDebug,
        Self::Testing,
        Self::Extensions,
        Self::Roam,
    ];

    /// Short accessible label for tooltips and headers.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Explorer => "Explorer",
            Self::Search => "Search",
            Self::SourceControl => "Source Control",
            Self::RunDebug => "Run & Debug",
            Self::Testing => "Testing",
            Self::Extensions => "Extensions",
            Self::Roam => "Roam",
        }
    }

    /// Icon slug registered in `gpui::assets::resolve_ui_icon`.
    #[must_use]
    pub const fn icon_name(self) -> &'static str {
        match self {
            Self::Explorer => "folder",
            Self::Search => "search",
            Self::SourceControl => "git-branch",
            Self::RunDebug => "play",
            Self::Testing => "check",
            Self::Extensions => "package",
            Self::Roam => "globe",
        }
    }

    /// Stable element ID slug for Activity Bar buttons.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Explorer => "explorer",
            Self::Search => "search",
            Self::SourceControl => "scm",
            Self::RunDebug => "debug",
            Self::Testing => "testing",
            Self::Extensions => "extensions",
            Self::Roam => "roam",
        }
    }
}

/// Active inline file/folder operation inside the Explorer rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplorerInlineOp {
    NewFile { parent_dir: String },
    NewFolder { parent_dir: String },
    Rename { target_rel: String, is_dir: bool },
    ConfirmDelete { target_rel: String, is_dir: bool },
}

/// Overlay views hosted temporarily on `MainStage` (replacing legacy flat `DesktopTab`s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainStageOverlay {
    Board,
    Roadmap,
    Proposals,
    Report,
    Eval,
    Roam,
}

impl MainStageOverlay {
    /// Returns the short UI overlay label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Board => "Board",
            Self::Roadmap => "Roadmap",
            Self::Proposals => "Proposals",
            Self::Report => "Report",
            Self::Eval => "Eval",
            Self::Roam => "Roam",
        }
    }
}

/// Appends UTF-8 text and trims from the front on a char boundary to stay within `max_bytes`.
pub fn append_bounded_utf8(buf: &mut String, chunk: &str, max_bytes: usize) {
    if max_bytes == 0 {
        buf.clear();
        return;
    }
    buf.push_str(chunk);
    if buf.len() <= max_bytes {
        return;
    }
    let mut drop_idx = buf.len() - max_bytes;
    while drop_idx < buf.len() && !buf.is_char_boundary(drop_idx) {
        drop_idx += 1;
    }
    buf.drain(..drop_idx);
}

pub(crate) fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

pub(crate) fn compute_hunk_change_id(path: &str, text: &str) -> ChangeId {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.ui.hunk.v2");
    hasher.update((path.len() as u64).to_le_bytes());
    hasher.update(path.as_bytes());
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    ChangeId(id)
}

pub(crate) type HunkHeaderMap = BTreeMap<[u8; 16], (String, String)>;

/// Returns the old and new line counts of a hunk header, such as `@@ -1,3 +1,2 @@`.
fn hunk_line_counts(header: &str) -> (usize, usize) {
    let mut counts = header
        .split(' ')
        .skip(1)
        .map(|range| match range.split_once(',') {
            Some((_, lines)) => lines.parse().unwrap_or(0),
            None => 1,
        });
    (counts.next().unwrap_or(0), counts.next().unwrap_or(0))
}

pub(crate) fn parse_unified_diff_with_headers(
    diff_text: &str,
) -> (Vec<ReviewHunkEntry>, HunkHeaderMap, bool) {
    let mut hunks = Vec::new();
    let mut headers = BTreeMap::new();
    let mut truncated_hunks = false;
    let mut current_path = "unknown".to_owned();
    let mut current_old_hdr = "--- a/unknown".to_owned();
    let mut current_new_hdr = "+++ b/unknown".to_owned();
    let mut current_lines: Vec<&str> = Vec::new();
    // Lines that the current hunk still has. In a hunk, a `--- ` line is a removed line that starts
    // with `-- `, such as a SQL comment, and not a file header.
    let (mut old_left, mut new_left) = (0usize, 0usize);

    let flush = |path: &str,
                 old_hdr: &str,
                 new_hdr: &str,
                 lines: &mut Vec<&str>,
                 out: &mut Vec<ReviewHunkEntry>,
                 hdr_map: &mut HunkHeaderMap,
                 truncated: &mut bool| {
        if lines.is_empty() {
            lines.clear();
            return;
        }
        if out.len() >= MAX_PARSED_HUNKS {
            *truncated = true;
            lines.clear();
            return;
        }
        let text = lines.join("\n");
        let change_id = compute_hunk_change_id(path, &text);
        hdr_map.insert(change_id.0, (old_hdr.to_owned(), new_hdr.to_owned()));
        out.push(ReviewHunkEntry {
            path: path.to_owned(),
            text,
            is_human_edit: false,
            change_id,
        });
        lines.clear();
    };

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush(
                &current_path,
                &current_old_hdr,
                &current_new_hdr,
                &mut current_lines,
                &mut hunks,
                &mut headers,
                &mut truncated_hunks,
            );
            if hunks.len() >= MAX_PARSED_HUNKS {
                truncated_hunks = true;
                break;
            }
            (old_left, new_left) = (0, 0);
            let mut parts = rest.split_whitespace();
            if let Some(a_part) = parts.next() {
                current_old_hdr = format!("--- {a_part}");
            }
            if let Some(b_part) = parts.next() {
                current_new_hdr = format!("+++ {b_part}");
                current_path = b_part.strip_prefix("b/").unwrap_or(b_part).to_owned();
            }
        } else if old_left == 0 && line.starts_with("--- ") {
            current_old_hdr = line.to_owned();
        } else if new_left == 0
            && let Some(rest) = line.strip_prefix("+++ ")
        {
            current_new_hdr = line.to_owned();
            let trimmed = rest.trim();
            if trimmed != "/dev/null" {
                current_path = trimmed.strip_prefix("b/").unwrap_or(trimmed).to_owned();
            }
        } else if line.starts_with("@@ ") {
            flush(
                &current_path,
                &current_old_hdr,
                &current_new_hdr,
                &mut current_lines,
                &mut hunks,
                &mut headers,
                &mut truncated_hunks,
            );
            if hunks.len() >= MAX_PARSED_HUNKS {
                truncated_hunks = true;
                break;
            }
            (old_left, new_left) = hunk_line_counts(line);
            current_lines.push(line);
        } else if !current_lines.is_empty()
            && (line.starts_with('+')
                || line.starts_with('-')
                || line.starts_with(' ')
                || line.starts_with('\\'))
        {
            if line.starts_with(['-', ' ']) {
                old_left = old_left.saturating_sub(1);
            }
            if line.starts_with(['+', ' ']) {
                new_left = new_left.saturating_sub(1);
            }
            current_lines.push(line);
        }
    }
    flush(
        &current_path,
        &current_old_hdr,
        &current_new_hdr,
        &mut current_lines,
        &mut hunks,
        &mut headers,
        &mut truncated_hunks,
    );
    (hunks, headers, truncated_hunks)
}

/// Parses unified diff text into bounded [`ReviewHunkEntry`] items.
pub fn parse_unified_diff_hunks(diff_text: &str) -> Vec<ReviewHunkEntry> {
    parse_unified_diff_with_headers(diff_text).0
}

/// Converts a compiled `srx-icons` RGBA8 token into a normalized GPUI [`Rgba`] color.
pub fn rgba8_to_gpui(c: Rgba8) -> Rgba {
    Rgba {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: f32::from(c.a) / 255.0,
    }
}

/// Sub-view displayed inside the right drawer when `active_drawer_tool == ToolId::Review`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReviewSubTab {
    #[default]
    Diff,
    Files,
    Approvals,
    Plan,
    Debug,
    Tests,
    Notebooks,
}

/// Active section inside the `Settings` modal overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsSection {
    #[default]
    Appearance,
    Editor,
    Agent,
    OpenCode,
    Plugins,
    Keybindings,
    ProfilesTrust,
    ImportVsCode,
    Pairing,
    Diagnostics,
    Report,
}

/// Summary produced by passive VS Code configuration import inside the Settings UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VsCodeImportUiSummary {
    pub settings_imported: usize,
    pub settings_ignored: usize,
    pub blocked_security_keys: Vec<String>,
    pub keybindings_imported: usize,
    pub tasks_detected: usize,
    pub workspace_files_detected: usize,
    pub notes: Vec<String>,
}

/// Computes the deterministic `blake3` key used to scope `workbench-layout.v2.json` entries.
pub fn compute_repo_root_hash(workspace_root: Option<&Path>, state_dir: Option<&Path>) -> [u8; 32] {
    if let Some(root) = workspace_root {
        let key_path = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        return *blake3::hash(key_path.to_string_lossy().as_bytes()).as_bytes();
    }
    if let Some(dir) = state_dir {
        let key_path = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        return *blake3::hash(key_path.to_string_lossy().as_bytes()).as_bytes();
    }
    *blake3::hash(b"srx:detached").as_bytes()
}

/// Root GPUI view wrapping [`DesktopShell`] and live `srxd` orchestration actions.
/// Pending confirmation state staged by an `srx://thread/` deep link (`>= 500 ms` dwell).
#[derive(Debug, Clone)]
pub struct PendingThreadJoin {
    pub thread_id: String,
    pub relay_url: String,
    pub opened_at: std::time::Instant,
    pub approval_id: Option<String>,
    pub challenge_blake3: Option<[u8; 32]>,
    pub minimized: bool,
}

/// Explicit scope applied when manually switching active provider accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuotaOverrideScope {
    #[default]
    PinThread,
    NextTurn,
    SetDefault,
}

impl QuotaOverrideScope {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PinThread => "Pin for this thread",
            Self::NextTurn => "Next turn only",
            Self::SetDefault => "Set default",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::PinThread => "This thread",
            Self::NextTurn => "Next turn",
            Self::SetDefault => "Default",
        }
    }
}

/// Non-blocking notice emitted in the thread stage when the active account rotates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationNotice {
    pub provider: String,
    pub to_provider: String,
    pub from_account_fp: String,
    pub from_label: String,
    pub to_account_fp: String,
    pub to_label: String,
    pub trigger: String,
    pub dismissed: bool,
}

/// Inline IDE assistance state extracted from the legacy Antigravity container.
#[derive(Debug, Clone)]
pub struct DesktopIdeAssistState {
    pub ide_completion: srx_editor::IdeCompletionState,
    pub inline_command: Option<srx_editor::InlineCommandSession>,
    pub inline_cmd_prompt: String,
    pub last_inline_checkpoint: Option<srx_editor::FileTurnCheckpoint>,
    pub inline_diff: Option<srx_editor::InlineDiffOverlay>,
    pub diagnostics: Vec<srx_editor::EditorDiagnostic>,
    pub code_lenses: Vec<srx_editor::CodeLensItem>,
}

impl Default for DesktopIdeAssistState {
    fn default() -> Self {
        Self {
            ide_completion: srx_editor::IdeCompletionState::new(),
            inline_command: None,
            inline_cmd_prompt: String::new(),
            last_inline_checkpoint: None,
            inline_diff: None,
            diagnostics: Vec::new(),
            code_lenses: Vec::new(),
        }
    }
}

impl DesktopIdeAssistState {
    /// Refreshes inline code lenses from the active buffer text and extension.
    pub fn refresh_code_lenses(&mut self, text: &str, ext: &str) {
        self.code_lenses = srx_editor::extract_code_lenses(text, ext);
    }

    /// Builds a diagnostic auto-fix plan for the indexed diagnostic, if present.
    pub fn build_diagnostic_autofix_plan(
        &self,
        index: usize,
        surrounding_lines: &[&str],
    ) -> Option<(srx_editor::DiagnosticAutoFixPlan, String)> {
        let diag = self.diagnostics.get(index)?;
        let plan = srx_editor::build_diagnostic_autofix(diag, surrounding_lines);
        let note = format!("[auto-fix] {}:{} {}", plan.file_path, plan.line, diag.code);
        Some((plan, note))
    }
}

/// Bounded Browser QA tool state for `ToolId::Browser`.
#[derive(Debug, Clone)]
pub struct DesktopBrowserToolState {
    pub url: String,
    pub frame_epoch: u64,
    pub refs: Vec<srx_proto::BrowserElementRefDto>,
    pub logs: Vec<String>,
    pub status: String,
    pub design_overlay: srx_kernel::design::DesignOverlayState,
    pub last_sourcemap_target: Option<srx_proto::DesignSourcemapResolveResp>,
    pub active_viewport: Option<srx_proto::ViewportSessionDto>,
    pub active_viewport_tiles: usize,
    pub active_viewport_bytes: u64,
    pub active_viewport_png_bytes: usize,
    pub active_viewport_image: Option<std::sync::Arc<gpui::RenderImage>>,
    pub active_viewport_image_dims: Option<(u32, u32)>,
    pub pending_allow_host: Option<String>,
}

impl Default for DesktopBrowserToolState {
    fn default() -> Self {
        Self {
            url: String::new(),
            frame_epoch: 0,
            refs: Vec::new(),
            logs: Vec::new(),
            status: "No active URL; loopback <branch>-<hash>.localhost or OS browser handoff"
                .to_owned(),
            design_overlay: srx_kernel::design::DesignOverlayState::new(),
            last_sourcemap_target: None,
            active_viewport: None,
            active_viewport_tiles: 0,
            active_viewport_bytes: 0,
            active_viewport_png_bytes: 0,
            active_viewport_image: None,
            active_viewport_image_dims: None,
            pending_allow_host: None,
        }
    }
}

impl DesktopBrowserToolState {
    /// Clears active viewport metadata and any decoded live frame image.
    pub fn clear_active_viewport(&mut self) {
        self.active_viewport = None;
        self.active_viewport_tiles = 0;
        self.active_viewport_bytes = 0;
        self.active_viewport_png_bytes = 0;
        self.active_viewport_image = None;
        self.active_viewport_image_dims = None;
    }

    /// Converts and stores a decoded live viewport frame, or clears it when absent or invalid.
    pub fn set_active_viewport_frame(
        &mut self,
        decoded: Option<&crate::media::DecodedRasterImage>,
    ) {
        if let Some(d) = decoded
            && let Some(render_img) = crate::gpui::overlays::decoded_raster_to_render_image(d)
        {
            self.active_viewport_image = Some(render_img);
            self.active_viewport_image_dims = Some((d.width, d.height));
        } else {
            self.active_viewport_image = None;
            self.active_viewport_image_dims = None;
        }
    }

    /// Appends a bounded browser console or network log line (max 64 entries).
    pub fn push_log(&mut self, line: impl Into<String>) {
        self.logs.push(line.into());
        if self.logs.len() > 64 {
            let excess = self.logs.len() - 64;
            self.logs.drain(0..excess);
        }
    }

    /// Toggles a Design Mode overlay shortcut (`A`, `G`, or `D`).
    pub fn toggle_design_overlay_key(
        &mut self,
        key: char,
    ) -> Option<srx_kernel::design::OverlayMode> {
        self.design_overlay.handle_shortcut_key(key)
    }

    /// Formats active Design Mode overlay shortcuts (`"A G D"` or `"off"`).
    #[must_use]
    pub fn active_design_shortcuts(&self) -> String {
        let mut parts = Vec::new();
        for (mode, label) in [
            (srx_kernel::design::OverlayMode::Alignment, "A"),
            (srx_kernel::design::OverlayMode::Grid, "G"),
            (srx_kernel::design::OverlayMode::Dimensions, "D"),
        ] {
            if self.design_overlay.is_mode_active(mode) {
                parts.push(label);
            }
        }
        if parts.is_empty() {
            "off".to_owned()
        } else {
            parts.join(" ")
        }
    }
}

/// Background schedules, usage, and plugin customization state for `ToolId::BackgroundTasks` and `ToolId::Plugins`.
#[derive(Debug, Clone)]
pub struct DesktopTasksToolState {
    pub schedules: Vec<srx_proto::ScheduleRecord>,
    pub schedule_cron: String,
    pub schedule_prompt: String,
    pub usage: Option<srx_proto::UsageSummaryResp>,
    pub customizations: srx_proto::CustomizationListResp,
    pub plugins_marketplace_view: bool,
}

impl Default for DesktopTasksToolState {
    fn default() -> Self {
        Self {
            schedules: Vec::new(),
            schedule_cron: "0 * * * *".to_owned(),
            schedule_prompt: String::new(),
            usage: None,
            customizations: srx_proto::CustomizationListResp::default(),
            plugins_marketplace_view: false,
        }
    }
}

impl DesktopTasksToolState {
    /// Parses `self.schedule_cron` into `(cron_expr, one_shot_delay_secs)`.
    pub fn parse_schedule_expr(&self) -> (Option<String>, Option<u64>) {
        let trimmed = self.schedule_cron.trim();
        if let Some(raw_secs) = trimmed.strip_prefix("@once:")
            && let Ok(secs) = raw_secs.parse::<u64>()
            && secs > 0
        {
            return (None, Some(secs));
        }
        (Some(trimmed.to_owned()), None)
    }
}

/// Workspace settings modal state synced with `srxd`.
#[derive(Debug, Clone)]
pub struct DesktopSettingsDeskState {
    pub model: srx_kit::WorkspaceSettingsModel,
    pub section: srx_kit::SettingsSection,
    pub search: String,
    pub project_scoped: bool,
    pub compact_width: bool,
    pub run_in_background: bool,
    pub auto_check_updates: bool,
    pub prangri: PrangriSettingsWidgets,
}

impl Default for DesktopSettingsDeskState {
    fn default() -> Self {
        Self {
            model: srx_kit::WorkspaceSettingsModel::default(),
            section: srx_kit::SettingsSection::Preferences,
            search: String::new(),
            project_scoped: false,
            compact_width: false,
            run_in_background: false,
            auto_check_updates: false,
            prangri: PrangriSettingsWidgets::default(),
        }
    }
}

impl DesktopSettingsDeskState {
    /// Returns filtered settings entries matching `self.search`.
    pub fn filtered_settings(&self) -> Vec<(srx_kit::SettingsSection, &'static str, String)> {
        self.model.search_settings(&self.search)
    }

    /// Cycles the permission preset (`Strict -> RequestReview -> ProceedInSandbox -> Auto`).
    pub fn cycle_permission_preset(&mut self) -> srx_kit::PermissionPreset {
        let next = match self.model.preset {
            srx_kit::PermissionPreset::Strict => srx_kit::PermissionPreset::RequestReview,
            srx_kit::PermissionPreset::RequestReview => srx_kit::PermissionPreset::ProceedInSandbox,
            srx_kit::PermissionPreset::ProceedInSandbox => srx_kit::PermissionPreset::Auto,
            srx_kit::PermissionPreset::Auto => srx_kit::PermissionPreset::Strict,
        };
        self.model.preset = next;
        next
    }

    /// Cycles an [`srx_kit::AccessPolicyMode`] (`Deny -> Ask -> Allow -> Deny`).
    pub const fn next_access_mode(mode: srx_kit::AccessPolicyMode) -> srx_kit::AccessPolicyMode {
        match mode {
            srx_kit::AccessPolicyMode::Deny => srx_kit::AccessPolicyMode::Ask,
            srx_kit::AccessPolicyMode::Ask => srx_kit::AccessPolicyMode::Allow,
            srx_kit::AccessPolicyMode::Allow => srx_kit::AccessPolicyMode::Deny,
        }
    }

    /// Applies persisted `AntigravitySettingsDto` fields from `srxd`.
    pub fn apply_settings_dto(&mut self, dto: &srx_proto::AntigravitySettingsDto) {
        self.model.active_model = dto.active_model.clone();
        self.model.thinking_level = dto.thinking_level.clone();
        self.model.sandbox_enabled = dto.sandbox_enabled;
        self.model.notifications_enabled = dto.notifications_enabled;
        self.model.keep_awake = dto.keep_awake;
        self.model.preset = match dto.preset.as_str() {
            "strict" => srx_kit::PermissionPreset::Strict,
            "proceed_in_sandbox" => srx_kit::PermissionPreset::ProceedInSandbox,
            "auto" => srx_kit::PermissionPreset::Auto,
            _ => srx_kit::PermissionPreset::RequestReview,
        };
        self.model.non_workspace_file_access = match dto.non_workspace_file_access.as_str() {
            "deny" => srx_kit::AccessPolicyMode::Deny,
            "allow" => srx_kit::AccessPolicyMode::Allow,
            _ => srx_kit::AccessPolicyMode::Ask,
        };
        self.model.internet_access = match dto.internet_access.as_str() {
            "deny" => srx_kit::AccessPolicyMode::Deny,
            "allow" => srx_kit::AccessPolicyMode::Allow,
            _ => srx_kit::AccessPolicyMode::Ask,
        };
        self.model.command_allowlist = dto.command_allowlist.clone();
        self.model.command_denylist = dto.command_denylist.clone();
        self.model.browser_allowlist = dto.browser_allowlist.clone();
        self.model.default_thread_provider = dto.default_thread_provider.clone();
        self.model.default_thread_env_mode = dto.default_thread_env_mode.clone();
        self.model.default_prompt_delivery = dto.default_prompt_delivery.clone();
        self.model.auto_checkpoint_per_turn = dto.auto_checkpoint_per_turn;
        self.model.default_pr_base_branch = dto.default_pr_base_branch.clone();
        self.model.control_plane_port = dto.control_plane_port;
        self.model.control_plane_port_offset = dto.control_plane_port_offset;
        self.model.t3_untrusted_hooks_blocked = dto.t3_untrusted_hooks_blocked;
        self.model.require_approval_for_new_devices = dto.require_approval_for_new_devices;
        self.model.show_byo_quota_telemetry = dto.show_byo_quota_telemetry;
        self.model.roam_start_app = dto.roam_start_app.clone();
        self.model.roam_chat_mode_default = dto.roam_chat_mode_default.clone();
        self.model.roam_transcript_detail_level = dto.roam_transcript_detail_level;
        self.model.roam_text_zoom_pct = dto.roam_text_zoom_pct;
        self.model.roam_show_all_things = dto.roam_show_all_things;
        self.model.roam_place_inherit_default = dto.roam_place_inherit_default;
        self.model.roam_public_hosts = dto.roam_public_hosts.clone();
        self.model.roam_a2a_enabled = dto.roam_a2a_enabled;
        self.model.roam_canvas_follow_enabled = dto.roam_canvas_follow_enabled;
        self.model.roam_widgets_sandbox_only = dto.roam_widgets_sandbox_only;
        self.model.roam_backup_target = dto.roam_backup_target.clone();
        self.model.roam_onboarding_completed = dto.roam_onboarding_completed;
        self.model.work_mode = dto.work_mode.clone();
        self.model.browser_tab_muted = dto.browser_tab_muted;
    }

    /// Serializes current UI settings into an `AntigravitySettingsUpdateReq` for `srxd`.
    #[must_use]
    pub fn to_settings_update_req(
        &self,
        workspace_trusted: bool,
    ) -> srx_proto::AntigravitySettingsUpdateReq {
        let preset = match self.model.preset {
            srx_kit::PermissionPreset::Strict => "strict",
            srx_kit::PermissionPreset::RequestReview => "request_review",
            srx_kit::PermissionPreset::ProceedInSandbox => "proceed_in_sandbox",
            srx_kit::PermissionPreset::Auto => "auto",
        };
        let access_str = |m: srx_kit::AccessPolicyMode| match m {
            srx_kit::AccessPolicyMode::Deny => "deny",
            srx_kit::AccessPolicyMode::Ask => "ask",
            srx_kit::AccessPolicyMode::Allow => "allow",
        };
        srx_proto::AntigravitySettingsUpdateReq {
            active_model: Some(self.model.active_model.clone()),
            thinking_level: Some(self.model.thinking_level.clone()),
            preset: Some(preset.to_owned()),
            sandbox_enabled: Some(self.model.sandbox_enabled),
            non_workspace_file_access: Some(
                access_str(self.model.non_workspace_file_access).to_owned(),
            ),
            internet_access: Some(access_str(self.model.internet_access).to_owned()),
            notifications_enabled: Some(self.model.notifications_enabled),
            keep_awake: Some(self.model.keep_awake),
            command_allowlist: Some(self.model.command_allowlist.clone()),
            command_denylist: Some(self.model.command_denylist.clone()),
            browser_allowlist: Some(self.model.browser_allowlist.clone()),
            default_thread_provider: Some(self.model.default_thread_provider.clone()),
            default_thread_env_mode: Some(self.model.default_thread_env_mode.clone()),
            default_prompt_delivery: Some(self.model.default_prompt_delivery.clone()),
            auto_checkpoint_per_turn: Some(self.model.auto_checkpoint_per_turn),
            default_pr_base_branch: Some(self.model.default_pr_base_branch.clone()),
            control_plane_port: Some(self.model.control_plane_port),
            control_plane_port_offset: Some(self.model.control_plane_port_offset),
            t3_untrusted_hooks_blocked: Some(self.model.t3_untrusted_hooks_blocked),
            require_approval_for_new_devices: Some(self.model.require_approval_for_new_devices),
            show_byo_quota_telemetry: Some(self.model.show_byo_quota_telemetry),
            roam_start_app: Some(self.model.roam_start_app.clone()),
            roam_chat_mode_default: Some(self.model.roam_chat_mode_default.clone()),
            roam_transcript_detail_level: Some(self.model.roam_transcript_detail_level),
            roam_text_zoom_pct: Some(self.model.roam_text_zoom_pct),
            roam_show_all_things: Some(self.model.roam_show_all_things),
            roam_place_inherit_default: Some(self.model.roam_place_inherit_default),
            roam_public_hosts: Some(self.model.roam_public_hosts.clone()),
            roam_a2a_enabled: Some(self.model.roam_a2a_enabled),
            roam_canvas_follow_enabled: Some(self.model.roam_canvas_follow_enabled),
            roam_widgets_sandbox_only: Some(self.model.roam_widgets_sandbox_only),
            roam_backup_target: Some(self.model.roam_backup_target.clone()),
            roam_onboarding_completed: Some(self.model.roam_onboarding_completed),
            work_mode: Some(self.model.work_mode.clone()),
            browser_tab_muted: Some(self.model.browser_tab_muted),
            project_scoped: self.project_scoped,
            trusted_workspace: workspace_trusted,
            ..srx_proto::AntigravitySettingsUpdateReq::default()
        }
    }
}

impl SharbhDesktopView {
    /// Captures the current workbench geometry into [`WorkbenchLayoutV1`].
    #[must_use]
    pub fn workbench_layout_snapshot(&self) -> WorkbenchLayoutV1 {
        let inspector_tab = match self.active_drawer_tool {
            srx_kit::ToolId::Plugins => "plugins",
            srx_kit::ToolId::BackgroundTasks => "agents",
            srx_kit::ToolId::BlockStack => "block_stack",
            srx_kit::ToolId::Browser => "browser",
            srx_kit::ToolId::Media => "media",
            _ => match self.review_sub_tab {
                ReviewSubTab::Approvals => "approvals",
                ReviewSubTab::Diff => "diff",
                ReviewSubTab::Files => "files",
                ReviewSubTab::Plan => "plan",
                ReviewSubTab::Debug => "debug",
                ReviewSubTab::Tests => "tests",
                ReviewSubTab::Notebooks => "notebooks",
            },
        };
        let center_split = if !self.terminal_drawer_open {
            "code_only"
        } else if self.terminal_maximized {
            "terminal_only"
        } else if self.terminal_split_axis == srx_kit::PaneSplitAxis::Vertical {
            "stacked"
        } else {
            "side_by_side"
        };
        let bottom_drawer_tab = match self.bottom_drawer_tab {
            srx_kit::BottomPanelTab::Terminal => "terminal",
            srx_kit::BottomPanelTab::Problems => "problems",
            srx_kit::BottomPanelTab::Output => "output",
            srx_kit::BottomPanelTab::DebugConsole => "debug_console",
            srx_kit::BottomPanelTab::Tasks => "tasks",
            srx_kit::BottomPanelTab::Processes => "processes",
        };
        WorkbenchLayoutV1 {
            schema_ver: crate::state::WORKBENCH_LAYOUT_SCHEMA_VER,
            rail_width_px: self.rail_width_px,
            rail_collapsed: self.sidebar_collapsed,
            inspector_width_px: self.inspector_width_px,
            inspector_open: self.inspector_open,
            inspector_tab: inspector_tab.to_owned(),
            center_split: center_split.to_owned(),
            split_ratio: self.split_ratio,
            bottom_drawer_tab: bottom_drawer_tab.to_owned(),
        }
        .sanitized()
    }

    /// Builds a validated [`WorkbenchLayoutV2`] snapshot scoped to `repo_root_hash`.
    pub fn workbench_layout_v2_snapshot(&self) -> WorkbenchLayoutV2 {
        let workspace_mode = match self.shell.layout.mode {
            WorkspaceMode::IdeFull => "ide_full",
            WorkspaceMode::ThreadFirst => "thread_first",
        };
        let active_drawer_tool = self.active_drawer_tool.slug();
        WorkbenchLayoutV2 {
            schema_ver: crate::state::WORKBENCH_LAYOUT_V2_SCHEMA_VER,
            repo_root_hash: self.repo_root_hash,
            workspace_mode: workspace_mode.to_owned(),
            rail_width_px: self.rail_width_px,
            rail_collapsed: self.sidebar_collapsed,
            drawer_width_px: self.inspector_width_px,
            drawer_open: self.inspector_open,
            active_drawer_tool: active_drawer_tool.to_owned(),
            terminal_drawer_open: self.terminal_drawer_open,
            terminal_height_px: self.terminal_height_px,
            pin_lock: true,
            split_ratio: self.split_ratio,
        }
    }

    /// Persists the active workbench layout atomically to `workbench-layout.v2.json`
    /// without mutating read-only `workbench-layout.v1.json` (no-op on TV kiosks or detached views).
    pub fn persist_workbench_layout(&self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let _ = save_workbench_layout_v2(
            &dir.join(WORKBENCH_LAYOUT_V2_FILENAME),
            &self.workbench_layout_v2_snapshot(),
        );
    }

    const fn resize_handle_owner_id(handle: crate::gpui::splits::ResizeHandle) -> u64 {
        match handle {
            crate::gpui::splits::ResizeHandle::Rail => 1,
            crate::gpui::splits::ResizeHandle::Inspector => 2,
            crate::gpui::splits::ResizeHandle::CenterSplit => 3,
            crate::gpui::splits::ResizeHandle::TerminalDock => 4,
        }
    }

    pub(crate) fn begin_resize(
        &mut self,
        handle: crate::gpui::splits::ResizeHandle,
        pos: gpui::Point<Pixels>,
    ) {
        use crate::gpui::splits::ResizeHandle;
        self.active_resize = Some(handle);
        self.shell.focus_modality = srx_kit::FocusModality::Pointer;
        self.shell.pointer_capture.begin_capture(
            Self::resize_handle_owner_id(handle),
            f32::from(pos.x).round() as i32,
            f32::from(pos.y).round() as i32,
        );
        match handle {
            ResizeHandle::Rail => {
                self.resize_origin_px = f32::from(pos.x);
                self.resize_start_val = self.rail_width_px;
            }
            ResizeHandle::Inspector => {
                self.resize_origin_px = f32::from(pos.x);
                self.resize_start_val = self.inspector_width_px;
            }
            ResizeHandle::CenterSplit => {
                if self.terminal_split_axis == srx_kit::PaneSplitAxis::Vertical {
                    self.resize_origin_px = f32::from(pos.y);
                } else {
                    self.resize_origin_px = f32::from(pos.x);
                }
                self.resize_start_val = self.split_ratio;
            }
            ResizeHandle::TerminalDock => {
                self.resize_origin_px = f32::from(pos.y);
                self.resize_start_val = self.terminal_height_px;
            }
        }
    }

    /// Returns `true` when the Zed / Zed-Delta file-tree project panel is docked on the right.
    pub fn project_panel_on_right(&self) -> bool {
        self.zed_delta.settings.project_panel_dock == srx_kit::ZedDockPosition::Right
    }

    pub(crate) fn update_resize(&mut self, pos: gpui::Point<Pixels>) -> bool {
        use crate::gpui::splits::ResizeHandle;
        let Some(handle) = self.active_resize else {
            return false;
        };
        if !self.shell.pointer_capture.update_pointer(
            f32::from(pos.x).round() as i32,
            f32::from(pos.y).round() as i32,
        ) {
            return false;
        }
        match handle {
            ResizeHandle::Rail => {
                let dx = if self.project_panel_on_right() {
                    self.resize_origin_px - f32::from(pos.x)
                } else {
                    f32::from(pos.x) - self.resize_origin_px
                };
                self.rail_width_px =
                    (self.resize_start_val + dx).clamp(MIN_RAIL_WIDTH_PX, MAX_RAIL_WIDTH_PX);
            }
            ResizeHandle::Inspector => {
                let dx = if self.project_panel_on_right() {
                    f32::from(pos.x) - self.resize_origin_px
                } else {
                    self.resize_origin_px - f32::from(pos.x)
                };
                self.inspector_width_px = (self.resize_start_val + dx)
                    .clamp(MIN_INSPECTOR_WIDTH_PX, MAX_INSPECTOR_WIDTH_PX);
            }
            ResizeHandle::CenterSplit => {
                let (delta, span) = if self.terminal_split_axis == srx_kit::PaneSplitAxis::Vertical
                {
                    (
                        f32::from(pos.y) - self.resize_origin_px,
                        self.center_stage_size_px.1.max(200.0),
                    )
                } else {
                    (
                        f32::from(pos.x) - self.resize_origin_px,
                        self.center_stage_size_px.0.max(200.0),
                    )
                };
                self.split_ratio =
                    (self.resize_start_val + delta / span).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
            }
            ResizeHandle::TerminalDock => {
                let dy = self.resize_origin_px - f32::from(pos.y);
                self.terminal_height_px = (self.resize_start_val + dy)
                    .clamp(MIN_TERMINAL_HEIGHT_PX, MAX_TERMINAL_HEIGHT_PX);
            }
        }
        true
    }

    pub(crate) fn finish_resize(&mut self) -> bool {
        self.shell.pointer_capture.end_capture();
        if self.active_resize.take().is_some() {
            self.persist_workbench_layout();
            return true;
        }
        false
    }

    pub(crate) fn reset_resize(&mut self, handle: crate::gpui::splits::ResizeHandle) {
        use crate::gpui::splits::ResizeHandle;
        match handle {
            ResizeHandle::Rail => self.rail_width_px = DEFAULT_RAIL_WIDTH_PX,
            ResizeHandle::Inspector => self.inspector_width_px = DEFAULT_INSPECTOR_WIDTH_PX,
            ResizeHandle::CenterSplit => self.split_ratio = DEFAULT_SPLIT_RATIO,
            ResizeHandle::TerminalDock => self.terminal_height_px = DEFAULT_TERMINAL_HEIGHT_PX,
        }
        self.active_resize = None;
        self.shell.pointer_capture.end_capture();
        self.persist_workbench_layout();
    }

    /// Steps a pane split by `delta` (pixels for Rail/Inspector, ratio delta for CenterSplit)
    /// to provide a WCAG 2.2 SC 2.5.7 drag-free resizing alternative.
    pub fn step_resize(&mut self, handle: crate::gpui::splits::ResizeHandle, delta: f32) {
        use crate::gpui::splits::ResizeHandle;
        match handle {
            ResizeHandle::Rail => {
                self.rail_width_px =
                    (self.rail_width_px + delta).clamp(MIN_RAIL_WIDTH_PX, MAX_RAIL_WIDTH_PX);
            }
            ResizeHandle::Inspector => {
                self.inspector_width_px = (self.inspector_width_px + delta)
                    .clamp(MIN_INSPECTOR_WIDTH_PX, MAX_INSPECTOR_WIDTH_PX);
            }
            ResizeHandle::CenterSplit => {
                self.split_ratio =
                    (self.split_ratio + delta).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
            }
            ResizeHandle::TerminalDock => {
                self.terminal_height_px = (self.terminal_height_px + delta)
                    .clamp(MIN_TERMINAL_HEIGHT_PX, MAX_TERMINAL_HEIGHT_PX);
            }
        }
        self.persist_workbench_layout();
    }

    /// Resets all pane split sizes to defaults (`WCAG 2.2 SC 2.5.7`).
    pub fn reset_all_splits(&mut self) {
        self.rail_width_px = DEFAULT_RAIL_WIDTH_PX;
        self.inspector_width_px = DEFAULT_INSPECTOR_WIDTH_PX;
        self.split_ratio = DEFAULT_SPLIT_RATIO;
        self.active_resize = None;
        self.persist_workbench_layout();
    }

    /// Toggles visibility of auto-folded boilerplate diff hunks (`Track B P1`).
    pub fn toggle_boilerplate_hunks(&mut self) -> bool {
        self.show_boilerplate_hunks = !self.show_boilerplate_hunks;
        self.show_boilerplate_hunks
    }

    /// Cycles the center split state (`code_only -> side_by_side -> stacked -> terminal_only -> code_only`).
    pub fn cycle_center_split(&mut self) -> &'static str {
        let next = if !self.terminal_drawer_open {
            self.terminal_drawer_open = true;
            self.terminal_maximized = false;
            self.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
            "side_by_side"
        } else if self.terminal_maximized {
            self.terminal_drawer_open = false;
            self.terminal_maximized = false;
            self.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
            "code_only"
        } else if self.terminal_split_axis == srx_kit::PaneSplitAxis::Horizontal {
            self.terminal_split_axis = srx_kit::PaneSplitAxis::Vertical;
            "stacked"
        } else {
            self.terminal_maximized = true;
            "terminal_only"
        };
        self.workspace.splits.bottom_dock.open = self.terminal_drawer_open;
        self.persist_workbench_layout();
        next
    }

    /// Returns `true` when the progressive 1-line Editor buffer strip should be visible (`design/workbench.md` Wave 3).
    #[must_use]
    pub fn show_editor_tab_strip(&self) -> bool {
        self.shell.layout.mode == WorkspaceMode::IdeFull
            || self.open_tabs.len() > 1
            || self.workspace.splits.root.pane_count() > 1
            || self.workspace.active_doc.as_ref().is_some_and(|d| d.dirty)
            || self.workspace.open_docs.values().any(|d| d.dirty)
    }

    /// Maps the currently open right drawer tab to a canonical [`srx_kit::ToolId`].
    #[must_use]
    pub fn current_drawer_tool(&self) -> Option<srx_kit::ToolId> {
        self.inspector_open.then_some(self.active_drawer_tool)
    }

    /// Updates the active right-drawer [`srx_kit::ToolId`] and optional [`ReviewSubTab`].
    pub fn set_drawer_view(&mut self, tool: srx_kit::ToolId, sub: Option<ReviewSubTab>) {
        self.active_drawer_tool = tool;
        if let Some(s) = sub {
            self.review_sub_tab = s;
        }
    }
}
