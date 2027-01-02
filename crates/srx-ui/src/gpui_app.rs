//! Native GPUI desktop shell rendered behind the `gpui-native` feature (`ADR-0001`).
//!
//! Connects `DesktopShell` and `DesktopDaemonClient` to native macOS Metal,
//! Linux Wayland/X11, and Windows Direct3D windows through vendored zero-`cbindgen`
//! `gpui_platform_apple` and zero-`option-ext` `zed-font-kit`.

use crate::backend::GpuiSurfaceBackend;
#[cfg(test)]
use crate::daemon::{DesktopLiveResult, DesktopLiveState};
use crate::fonts::DesktopFontProfile;
pub use crate::gpui::composer::{ChatTurnErrorBanner, trust_tier_label};
use crate::gpui::daemon_bridge::{BgIpcDispatcher, WakeupFlag};
use crate::shell::DesktopShell;
#[cfg(test)]
use crate::state::{
    DEFAULT_INSPECTOR_WIDTH_PX, DEFAULT_RAIL_WIDTH_PX, DEFAULT_SPLIT_RATIO, MAX_INSPECTOR_WIDTH_PX,
    MAX_RAIL_WIDTH_PX, WorkbenchLayoutV1,
};
use crate::state::{
    QuotaPanelStateV1, SESSION_HEADERS_FILENAME, WORKBENCH_LAYOUT_FILENAME,
    WORKBENCH_LAYOUT_V2_FILENAME, WorkbenchLayoutV2, load_or_migrate_workbench_layout_v2,
};
use crate::terminal::TerminalScreen;
use crate::workspace::{HotExitSaveOutcome, WorkspaceWorkbenchState};
use crate::zed_ai::{AgentPanelController, EditPredictionController, InlineAssistantController};
use crate::zed_collab::CollabWorkbenchModel;
use crate::zed_delta::ZedDeltaWorkbench;
#[cfg(test)]
use crate::zed_runtime::DapStepAction;
use crate::zed_runtime::{
    DapWorkbenchModel, ExtensionWorkbenchModel, RemoteWorkbenchModel, ReplWorkbenchModel,
};
use gpui::{
    Bounds, ClipboardItem, Context, FocusHandle, KeyDownEvent, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, Pixels, ScrollHandle, SharedString, Subscription, Task,
    UniformListScrollHandle, Window, div, prelude::*, px,
};
#[cfg(test)]
use gpui::{WindowBackgroundAppearance, point};
#[cfg(test)]
use srx_editor::TextBuffer;
use srx_icons::theme::ThemeId;
#[cfg(test)]
use srx_kit::{DiffScopeMode, OverlayKind, PacingTier, ReviewHunkEntry, SurfaceError};
use srx_kit::{PartFlushReport, PartRegion, PlanDagLayout, WorkspaceMode};
#[cfg(test)]
use srx_proto::ChangeId;
use srx_proto::{
    IndexStatusResp, LoopStartResponse, MapRpcResponse, McpCallResp, McpGrantDto, McpProbeResp,
    McpStatusResp, PlanGetResponse, PlanListItem, RelayProbeResp, RelayStatusResp, ReportDraft,
    ReportValidationResult, VerifySelfTestResp, VerifyStatusResp, WorkDispatchResponse,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::rc::Rc;

use crate::gpui::state::HunkHeaderMap;
pub use crate::gpui::state::{
    ActivityBarView, DesktopBrowserToolState, DesktopIdeAssistState, DesktopSettingsDeskState,
    DesktopTasksToolState, ExplorerInlineOp, InputTarget, MAX_INPUT_BUF_BYTES, MAX_PARSED_HUNKS,
    MAX_TERMINAL_SCROLLBACK_BYTES, MAX_WORKTREE_DIFF_BYTES, MainStageOverlay, PendingThreadJoin,
    QuotaOverrideScope, ReviewSubTab, RotationNotice, ScmFileStatus, ScmPanelState,
    SettingsSection, VsCodeImportUiSummary, append_bounded_utf8, compute_repo_root_hash,
    parse_unified_diff_hunks, rgba8_to_gpui,
};
#[cfg(feature = "gpui-native")]
pub use crate::gpui::window::{
    NativeBenchOptions, run_native_bench, run_native_window, run_native_window_with_app_mode,
    run_native_window_with_fonts, run_native_window_with_morph, run_native_window_with_morph_level,
    run_native_window_with_surface_config,
};
pub use crate::gpui::window::{
    WindowReopenSnapshot, native_backend_label, resolve_native_window_background,
    resolve_reopen_effective_backdrop,
};

pub struct SharbhDesktopView {
    pub shell: DesktopShell,
    pub active_stage_overlay: Option<MainStageOverlay>,
    pub primary_workspace_root: Option<PathBuf>,
    pub selected_worktree: Option<String>,
    pub prefer_main_repo: bool,
    pub selected_run: Option<String>,
    pub selected_session: Option<String>,
    pub session_cursors: BTreeMap<String, u64>,
    pub session_cursor_trackers: BTreeMap<String, srx_kit::TerminalCursorTracker>,
    pub terminal_emulators: BTreeMap<String, TerminalScreen>,
    pub terminal_drawer_open: bool,
    pub terminal_drawer_expanded: bool,
    pub sidebar_collapsed: bool,
    pub rail_width_px: f32,
    pub inspector_width_px: f32,
    pub open_tabs: Vec<String>,
    pub closed_tabs: Vec<String>,
    pub nav_history: srx_kit::NavHistory,
    pub(crate) nav_jumping: bool,
    pub terminal_split_axis: srx_kit::PaneSplitAxis,
    pub terminal_maximized: bool,
    pub split_ratio: f32,
    pub(crate) active_resize: Option<crate::gpui::splits::ResizeHandle>,
    pub(crate) resize_origin_px: f32,
    pub(crate) resize_start_val: f32,
    pub(crate) center_stage_size_px: (f32, f32),
    pub inspector_open: bool,
    pub review_sub_tab: ReviewSubTab,
    pub review_proof: crate::gpui::review::DesktopReviewProofState,
    pub bottom_drawer_tab: srx_kit::BottomPanelTab,
    pub quota_panel: QuotaPanelStateV1,
    pub quota_override_scope: QuotaOverrideScope,
    pub rotation_notice: Option<RotationNotice>,
    pub(crate) last_active_account: Option<(String, String, String)>,
    pub minimap_visible: bool,
    pub word_wrap: bool,
    pub rulers: Vec<u16>,
    pub default_tab_size: u8,
    pub default_use_spaces: bool,
    pub trim_trailing_whitespace_on_save: bool,
    pub ensure_newline_at_eof_on_save: bool,
    pub breadcrumbs_visible: bool,
    pub sticky_scroll_visible: bool,
    pub outline_visible: bool,
    pub multi_diff_visible: bool,
    pub preview_mode: crate::subsystems::PreviewSurfaceMode,
    pub show_boilerplate_hunks: bool,
    pub palette_open: bool,
    pub palette_query: String,
    pub palette_selected: usize,
    pub quick_open_selected: usize,
    pub settings_open: bool,
    pub settings_section: SettingsSection,
    pub morph_popover_open: bool,
    pub identity_popover_open: bool,
    pub settings_scope: srx_kit::SettingScope,
    pub settings_modified_only: bool,
    pub settings_raw_view: bool,
    pub keybindings_query: String,
    pub vscode_import_summary: Option<VsCodeImportUiSummary>,
    pub problems_filter_severity: u8,
    pub centered_layout_enabled: bool,
    pub distraction_free: bool,
    pub keymap_preset: srx_kit::KeymapPreset,
    pub imported_sublime_rules: Vec<srx_kit::KeybindingRule>,
    pub imported_sublime_snippets: Vec<srx_kit::SublimeSnippet>,
    pub imported_sublime_color_scheme: Option<srx_kit::SublimeColorScheme>,
    pub last_sublime_import_report: Option<srx_kit::ImportReport>,
    pub pending_chord: srx_kit::PendingChord,
    pub ui_density: srx_kit::density::UiDensity,
    pub(crate) pending_deferred_sync: bool,
    pub approval_capsule_open: bool,
    pub approval_esc_hint_visible: bool,
    pub approval_selected: usize,
    pub(crate) approval_dwell_started_at: Option<std::time::Instant>,
    pub ime_state: crate::gpui::input::TextInputImeState,
    pub term_selection: Option<((usize, usize), (usize, usize))>,
    pub term_dragging: bool,
    pub editor_dragging: bool,
    pub context_menu: Option<crate::gpui::context_menu::ContextMenuState>,
    pub inline_hunk_preview: Option<crate::ide::InlineHunkPreview>,
    pub(crate) editor_drag_granularity: u8,
    pub(crate) editor_drag_anchor_span: Option<(srx_editor::CharOffset, srx_editor::CharOffset)>,
    pub(crate) editor_text_origin_x_px: Rc<Cell<Option<f32>>>,
    pub(crate) term_scroll_accum_px: f32,
    pub(crate) last_term_dims: BTreeMap<String, (u16, u16)>,
    pub last_term_bounds: Option<Bounds<Pixels>>,
    pub(crate) last_term_bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>>,
    pub(crate) last_term_metrics_cell: Rc<Cell<(f32, f32)>>,
    pub(crate) term_render_cache: Rc<RefCell<crate::gpui::pty::TerminalRenderCache>>,
    pub(crate) code_decoration_cache: Rc<RefCell<crate::gpui::code::LineDecorationCache>>,
    pub(crate) pending_term_resize_seq: u64,
    pub(crate) pending_term_resize_dims: Option<(String, u16, u16)>,
    pub(crate) term_resize_task: Option<Task<()>>,
    pub terminal_height_px: f32,
    pub(crate) repo_root_hash: [u8; 32],
    pub(crate) daemon_worker: Option<crate::daemon::DaemonWorker>,
    pub(crate) quota_event_sub: Option<crate::daemon::QuotaEventSubscriber>,
    pub(crate) ui_event_sub: Option<crate::daemon::UiEventSubscriber>,
    pub(crate) last_quota_push_rev: u64,
    pub(crate) last_discovery_push_epoch: u64,
    pub(crate) last_usage_rollup_push_epoch: u64,
    pub(crate) daemon_wakeup: std::sync::Arc<WakeupFlag>,
    pub(crate) bg_ipc: BgIpcDispatcher,
    pub(crate) daemon_req_seq: u64,
    pub(crate) daemon_worker_drain_task: Option<Task<()>>,
    pub raster_cache: crate::media::RasterLruCache,
    pub(crate) raster_decode_task: Option<Task<()>>,
    pub rail_scroll: ScrollHandle,
    pub code_scroll: UniformListScrollHandle,
    pub diff_scroll: UniformListScrollHandle,
    pub diff_truncated: bool,
    pub inspector_scroll: ScrollHandle,
    pub thread_scroll: ScrollHandle,
    pub collapsed_dirs: BTreeSet<String>,
    pub activity_bar_view: ActivityBarView,
    pub explorer_selected_path: Option<String>,
    pub explorer_inline_op: Option<ExplorerInlineOp>,
    pub explorer_inline_buf: String,
    pub explorer_empty_dirs: BTreeSet<String>,
    pub explorer_scroll: UniformListScrollHandle,
    pub scm: ScmPanelState,
    pub last_part_flush: PartFlushReport,
    pub window_dormant: bool,
    pub live_stream_loop_running: bool,
    pub(crate) morph_clock_start: std::time::Instant,
    pub(crate) surface_config_path: Option<PathBuf>,
    pub tv_disconnected_secs: u64,
    pub tv_minute_tick: u64,
    pub(crate) prior_input: InputTarget,
    pub streaming_enabled: bool,
    pub stream_poll_count: u64,
    pub selected_hunk_index: usize,
    pub(crate) hunk_headers: HunkHeaderMap,
    pub(crate) last_rejected_patches: Vec<String>,
    pub last_map: Option<MapRpcResponse>,
    pub last_work_dispatch: Option<WorkDispatchResponse>,
    pub last_loop_start: Option<LoopStartResponse>,
    pub plan_mermaid: Option<String>,
    pub plan_layout: Option<PlanDagLayout>,
    pub plan_direction_lr: bool,
    pub plan_items: Vec<PlanListItem>,
    pub selected_plan_key: Option<String>,
    pub selected_plan_detail: Option<PlanGetResponse>,
    pub last_index_status: Option<IndexStatusResp>,
    pub outliner: crate::gpui::outliner::DesktopOutlinerState,
    pub last_verify_status: Option<VerifyStatusResp>,
    pub last_verify_self_test: Option<VerifySelfTestResp>,
    pub last_relay_status: Option<RelayStatusResp>,
    pub last_relay_probe: Option<RelayProbeResp>,
    pub last_mcp_status: Option<McpStatusResp>,
    pub protocol_surface: srx_proto::ProtocolSurfaceState,
    pub last_mcp_probe: Option<McpProbeResp>,
    pub last_mcp_grants: Vec<McpGrantDto>,
    pub last_mcp_call: Option<McpCallResp>,
    pub active_report_draft: Option<ReportDraft>,
    pub active_report_validation: Option<ReportValidationResult>,
    pub workspace: WorkspaceWorkbenchState,
    pub oc: crate::opencode_desk::OpenCodeDeskState,
    pub ide_assist: DesktopIdeAssistState,
    pub browser_tool: DesktopBrowserToolState,
    pub active_spaces: Vec<srx_proto::SpaceSummaryDto>,
    pub spaces_status: String,
    pub tasks_tool: DesktopTasksToolState,
    pub settings_desk: DesktopSettingsDeskState,
    pub eval_gate: srx_kit::EvalGateView,
    pub zed_prediction: EditPredictionController,
    pub zed_inline: InlineAssistantController,
    pub zed_agent: AgentPanelController,
    pub zed_dap: DapWorkbenchModel,
    pub zed_repl: ReplWorkbenchModel,
    pub zed_remote: RemoteWorkbenchModel,
    pub zed_extensions: ExtensionWorkbenchModel,
    pub zed_collab: CollabWorkbenchModel,
    pub(crate) active_lsp_languages: std::collections::BTreeSet<String>,
    /// Open documents per live server, keyed by (language, path); only the IPC worker writes it.
    pub(crate) lsp_open_docs:
        std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<(String, String)>>>,
    pub(crate) lsp_version: i32,
    /// Text hashes captured when the current code actions were requested. A stored action is
    /// applied only if every file it touches still hashes to its captured value. A hash is a text
    /// identity; a buffer revision is not, because close and reopen can reuse a number.
    pub(crate) lsp_code_actions_guard: Option<std::collections::BTreeMap<String, [u8; 32]>>,
    pub pending_thread_join: Option<PendingThreadJoin>,
    pub(crate) deep_link_guard: crate::security::DeepLinkGuard,
    pub zed_delta: ZedDeltaWorkbench,
    pub roam: crate::roam::RoamDesktopState,
    pub active_input: InputTarget,
    pub editor_line_buf: String,
    pub editor_find_buf: String,
    pub editor_replace_buf: String,
    pub editor_find_case_sensitive: bool,
    pub editor_find_whole_word: bool,
    pub editor_find_regex: bool,
    pub editor_replace_preserve_case: bool,
    pub editor_clipboard: Option<srx_editor::CopyCutPayload>,
    pub editor_clipboard_history: Vec<srx_editor::CopyCutPayload>,
    pub session_input_buf: String,
    pub(crate) focus_handle: Option<FocusHandle>,
    pub status_message: String,
    pub(crate) worktree_counter: u32,
    pub(crate) run_counter: u32,
    pub(crate) plan_task_counter: u32,
    pub(crate) zen_saved_sidebar_collapsed: Option<bool>,
    pub(crate) df_saved_chrome: Option<(bool, bool, bool)>,
    pub focus_restore_stack: srx_kit::FocusRestoreStack,
    pub active_drawer_tool: srx_kit::ToolId,
    pub last_bg_tasks: Option<srx_proto::BgTasksSummaryResp>,
    pub last_orca_mailbox: Vec<srx_proto::MailboxMessage>,
    pub last_orca_dispatches: Vec<srx_proto::DispatchRecord>,
    pub orca_mailbox_composer_open: bool,
    pub orca_mailbox_recipient: String,
    pub orca_mailbox_draft: String,
    pub orca_task_composer_open: bool,
    pub orca_task_draft: String,
    pub orca_gate_composer_open: bool,
    pub orca_gate_draft: String,
    pub last_media_stat: Option<srx_proto::MediaStatRangeResp>,
    pub last_media_preview: Option<srx_proto::MediaRenderPreviewResp>,
    pub media_preview_zoom: f32,
    pub media_pdf_page: usize,
    pub last_webview_health: Option<srx_proto::WebviewHealthResp>,
    pub workbench_surface_cfg: crate::state::UserSurfaceConfig,
    pub minimal_shell: srx_kit::MinimalShellState,
    pub status_bar_peek_open: bool,
    pub canvas_hint_dismissed: bool,
    pub tab_strip: srx_kit::TabStripState,
    pub swipe_tracker: crate::gpui::tabs::TwoFingerSwipeTracker,
    pub edge_hot_zone: crate::gpui::tabs::EdgeHotZoneState,
    pub chat_stream: crate::gpui::chat_stream::ChatStreamCoordinator,
    pub chat_timeline: crate::gpui::markdown::IncrementalMarkdownDoc,
    pub chat_composer_model: crate::gpui::composer::ComposerModel,
    pub chat_backends: Vec<srx_proto::ChatBackendEntry>,
    pub selected_backend_id: Option<String>,
    pub chat_egress_tier: srx_proto::EgressTier,
    pub last_chat_error: Option<ChatTurnErrorBanner>,
    pub last_submitted_prompt: Option<String>,
    pub pending_secret_override: bool,
    pub tab_overflow_open: bool,
    pub approval_beacon_popover_open: bool,
    pub backend_picker_open: bool,
    pub mode_picker_open: bool,
    pub caption_zone_hovered: bool,
    pub window_controls_hovered: bool,
    pub(crate) top_hover_watcher_active: bool,
    pub os_prefers_dark: bool,
    pub theme_polarity_pinned: bool,
    pub(crate) last_native_titlebar_visible: Option<bool>,
    pub(crate) status_toast_last_seen: String,
    pub(crate) status_toast_shown_at_ms: Option<u64>,
    pub(crate) status_toast_dismissed: bool,
    pub win_chrome_fallback: srx_sys::hardware::WindowsChromeFallback,
    pub dynamic_type_scale: f32,
    pub(crate) terminal_prior_input: InputTarget,
    pub(crate) monotonic_origin: std::time::Instant,
    pub(crate) user_surface_config_path: Option<PathBuf>,
    pub(crate) chat_backend_driver: Option<std::sync::Arc<crate::daemon::LiveDaemonBackendDriver>>,
    pub(crate) chat_events_rx: Option<std::sync::mpsc::Receiver<srx_proto::ChatStreamEvent>>,
    pub(crate) chat_turn_streamed_delta: bool,
    #[allow(dead_code)]
    pub(crate) platform_subscriptions: Vec<Subscription>,
    /// Per-workspace hot-exit journal directory, set when a daemon state dir is known.
    pub(crate) hotexit_dir: Option<PathBuf>,
    /// Canonical profile string for the hot-exit journal (`desktop-editor:<repo>`).
    pub(crate) hotexit_profile: String,
    /// Draft IDs this window wrote or restored.
    pub(crate) hotexit_owned: BTreeSet<String>,
    /// Digest of the last journaled dirty state, so an unchanged tick skips the write.
    pub(crate) hotexit_last_signature: Option<[u8; 32]>,
    /// Whether the on-demand autosave loop is alive; it self-terminates when idle.
    pub(crate) hotexit_autosave_running: bool,
    /// Per-profile owner lock, held for the window's life and freed by the OS on crash. Only the
    /// holder restores drafts at boot, so a second live window never adopts another's unsaved work.
    pub(crate) hotexit_owner_lock: srx_sys::AdvisoryFileLock,
    /// Whether this window currently holds the owner lock. A non-owner retries it at each tick.
    pub(crate) hotexit_is_owner: bool,
    /// Optional safe seqlock-copied `DirectSurfaceSlot` bridge for custom GPUI element painting.
    pub direct_surface:
        Option<std::rc::Rc<std::cell::RefCell<crate::app_mode::DirectSurfaceBridge>>>,
}

/// Canonical profile string for the per-workspace desktop hot-exit journal.
fn desktop_editor_hot_exit_profile(workspace_root: Option<&std::path::Path>) -> String {
    let canonical = workspace_root
        .and_then(|p| std::fs::canonicalize(p).ok())
        .filter(|p| p.parent().is_some())
        .map(|p| p.to_string_lossy().into_owned());
    match canonical {
        Some(repo) => format!("desktop-editor:{repo}"),
        None => "desktop-editor:default".to_owned(),
    }
}

/// Per-workspace hot-exit directory under the daemon state dir, isolated by profile hash.
fn desktop_editor_hot_exit_dir(
    state_dir: &std::path::Path,
    workspace_root: Option<&std::path::Path>,
) -> PathBuf {
    let bucket = srx_kit::profile_hash_8hex(&desktop_editor_hot_exit_profile(workspace_root));
    state_dir
        .join("hotexit")
        .join("desktop-editor")
        .join(bucket)
}

/// Wall-clock milliseconds for hot-exit entry timestamps.
fn desktop_now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lock-acquire budget for the periodic autosave tick: short, never blocks typing for long.
const HOT_EXIT_TICK_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(8);
/// Lock-acquire budget on the final quit path: longer, since it is the last chance to persist.
const HOT_EXIT_QUIT_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// Outcome of trying to claim the per-profile hot-exit owner lock.
enum HotExitOwner {
    /// This window holds the lock and may restore drafts.
    Owned,
    /// Another live window holds the lock; do not restore.
    NotOwned,
    /// Locking is unavailable (a filesystem without flock). Behave as owner so drafts are never
    /// lost, accepting that two such windows may both restore.
    Unsupported,
}

/// Tries to claim the per-profile owner lock in the hot-exit directory (under the state dir only).
fn desktop_hotexit_try_own(
    lock: &srx_sys::AdvisoryFileLock,
    hot_exit_dir: &std::path::Path,
) -> HotExitOwner {
    use srx_sys::FileLock as _;
    if srx_sys::ensure_private_dir(hot_exit_dir, "desktop hot exit dir").is_err() {
        return HotExitOwner::Unsupported;
    }
    let lock_path = hot_exit_dir.join("owner.lock");
    match lock.try_lock_exclusive(&lock_path.to_string_lossy()) {
        Ok(true) => HotExitOwner::Owned,
        Ok(false) => HotExitOwner::NotOwned,
        Err(_) => HotExitOwner::Unsupported,
    }
}

impl SharbhDesktopView {
    /// Reconciles dirty editor drafts into the hot-exit journal on quit, covering every quit path.
    ///
    /// Ownership-replace removes entries for files this window saved, undid, closed, or filled
    /// with a secret, keeps other windows' entries, and removes the journal when nothing remains.
    /// A failed write keeps the last good journal.
    pub fn persist_hotexit_on_quit(&mut self) {
        let Some(dir) = self.hotexit_dir.clone() else {
            return;
        };
        self.workspace.sync_active_doc_into_map();
        let profile = self.hotexit_profile.clone();
        // The quit path waits longer for the lock, because it is the last chance to persist.
        match self.workspace.save_hot_exit(
            &dir,
            &profile,
            desktop_now_unix_ms(),
            &self.hotexit_owned,
            HOT_EXIT_QUIT_LOCK_WAIT,
        ) {
            Ok(HotExitSaveOutcome::Written(owned)) => {
                self.hotexit_owned = owned;
                self.hotexit_last_signature = Some(self.workspace.hotexit_dirty_signature());
            }
            // Lock busy for the whole budget, or a write error: keep the in-memory draft and do
            // not record a false "saved" signature. Nothing more can run on the final quit path.
            Ok(HotExitSaveOutcome::LockBusy) | Err(_) => {}
        }
    }

    /// Writes dirty drafts during a session, only when a buffer revision or the dirty set changed.
    ///
    /// Returns `true` while the autosave loop should keep waking, and `false` when the window is
    /// idle (nothing dirty, nothing owned) or the journal already matches the current state, so
    /// the loop stops and a later edit re-arms it through `render`.
    pub fn hotexit_autosave_tick(&mut self) -> bool {
        let Some(dir) = self.hotexit_dir.clone() else {
            return false;
        };
        // A non-owner retries the owner lock after an edit. While it stays idle, a new window can
        // still restore its drafts after the previous owner quits.
        if !self.hotexit_is_owner {
            self.hotexit_try_become_owner(&dir);
        }
        let has_dirty = self.workspace.active_doc.as_ref().is_some_and(|d| d.dirty)
            || self.workspace.open_docs.values().any(|d| d.dirty);
        if !has_dirty && self.hotexit_owned.is_empty() {
            return false;
        }
        self.workspace.sync_active_doc_into_map();
        let sig = self.workspace.hotexit_dirty_signature();
        if Some(sig) == self.hotexit_last_signature {
            // The journal already reflects the current state. Stop waking; an edit changes the
            // signature and re-arms the loop through render.
            return false;
        }
        let profile = self.hotexit_profile.clone();
        match self.workspace.save_hot_exit(
            &dir,
            &profile,
            desktop_now_unix_ms(),
            &self.hotexit_owned,
            HOT_EXIT_TICK_LOCK_WAIT,
        ) {
            Ok(HotExitSaveOutcome::Written(owned)) => {
                self.hotexit_owned = owned;
                self.hotexit_last_signature = Some(sig);
                true
            }
            // Lock busy: the draft is NOT on disk. Keep the loop alive and leave the signature
            // unset, so the next tick retries instead of treating this state as saved.
            Ok(HotExitSaveOutcome::LockBusy) => true,
            // A write error: keep the last good journal and retry on the next wake.
            Err(_) => true,
        }
    }

    /// A non-owner window retries the per-profile owner lock, becoming owner once it is free.
    fn hotexit_try_become_owner(&mut self, hot_exit_dir: &std::path::Path) {
        use srx_sys::FileLock as _;
        let lock_path = hot_exit_dir.join("owner.lock");
        if let Ok(true) = self
            .hotexit_owner_lock
            .try_lock_exclusive(&lock_path.to_string_lossy())
        {
            self.hotexit_is_owner = true;
        }
    }

    /// Returns the hot-exit journal directory, for tests that inspect or lock the journal.
    pub fn hotexit_journal_dir(&self) -> Option<std::path::PathBuf> {
        self.hotexit_dir.clone()
    }

    /// Reports whether this window currently holds the per-profile owner lock (tests).
    pub fn hotexit_is_owner(&self) -> bool {
        self.hotexit_is_owner
    }

    /// Decides, cheaply on the render path, whether the autosave loop should start.
    ///
    /// Arms when a draft is dirty, or when this window still owns journal entries that a save,
    /// undo, or close may have made stale, but only when the cheap change signature differs from
    /// the journaled one. The signature folds revisions and lengths, never file content, so large
    /// buffers never slow typing (design/sublime.md FF-176).
    pub fn hotexit_should_arm(&self) -> bool {
        if self.hotexit_dir.is_none() {
            return false;
        }
        let has_dirty = self.workspace.active_doc.as_ref().is_some_and(|d| d.dirty)
            || self.workspace.open_docs.values().any(|d| d.dirty);
        if !has_dirty && self.hotexit_owned.is_empty() {
            return false;
        }
        Some(self.workspace.hotexit_dirty_signature()) != self.hotexit_last_signature
    }

    /// Starts the on-demand autosave loop when there is new journal work and it is not running.
    ///
    /// Called from `render`, which runs on edits but never at rest, so an idle window does no
    /// periodic work. The loop writes at most every two seconds and stops itself when the journal
    /// matches, so a crash before a clean quit still leaves a recoverable journal.
    pub(crate) fn arm_hotexit_autosave(&mut self, cx: &mut Context<'_, Self>) {
        if self.hotexit_autosave_running || !self.hotexit_should_arm() {
            return;
        }
        self.hotexit_autosave_running = true;
        cx.spawn(
            async move |this: gpui::WeakEntity<Self>, cx: &mut gpui::AsyncApp| {
                loop {
                    cx.background_executor()
                        .timer(std::time::Duration::from_secs(2))
                        .await;
                    match this.update(cx, |view, _| view.hotexit_autosave_tick()) {
                        Ok(true) => continue,
                        _ => break,
                    }
                }
                let _ = this.update(cx, |view, _| {
                    view.hotexit_autosave_running = false;
                });
            },
        )
        .detach();
    }
}

impl SharbhDesktopView {
    /// Resolves Stage 4 cross-OS window controls (`design/canvas.md` Item 21).
    #[must_use]
    pub fn resolved_window_controls(
        &self,
        platform: srx_kit::WindowChromePlatform,
        decorations: srx_kit::WindowDecorationMode,
        is_fullscreen: bool,
        chrome_pinned_or_revealed: bool,
    ) -> srx_kit::ResolvedWindowControls {
        srx_kit::resolve_window_controls(srx_kit::WindowControlsInput {
            platform,
            decorations,
            is_fullscreen,
            kiosk_tv: self.shell.is_kiosk_tv(),
            caption_zone_hovered: self.caption_zone_hovered || self.window_controls_hovered,
            win_slate_mode: self.win_chrome_fallback.slate_mode,
            high_contrast: self.win_chrome_fallback.high_contrast
                || self.shell.theme_ref().is_high_contrast(),
            chrome_pinned_or_revealed,
        })
    }

    /// Handles the clickable macOS fullscreen top-left reveal anchor (`design/canvas.md` Stage 4).
    pub fn toggle_fullscreen_reveal_anchor(&mut self) {
        if self.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide {
            let _ = self
                .tab_strip
                .toggle_reveal(srx_kit::TabStripRevealTrigger::Keyboard);
        } else {
            self.open_morph_popover();
        }
    }

    /// Creates a native desktop view and runs one non-fatal daemon sync when `state_dir` is set.
    pub fn new(
        state_dir: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
    ) -> Self {
        Self::with_workspace(state_dir, None, kiosk_tv, theme_id, cvd_safe)
    }

    /// Creates a native desktop view with optional daemon `state_dir` and `workspace_root`.
    pub fn with_workspace(
        state_dir: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
    ) -> Self {
        Self::with_workspace_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            false,
        )
    }

    /// Creates a desktop view that defers `sync_daemon()` and `workspace.rescan()` off frame 0 (`FF-175`).
    pub fn with_workspace_deferred(
        state_dir: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
    ) -> Self {
        Self::with_workspace_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            true,
        )
    }

    pub(crate) fn with_workspace_inner(
        state_dir: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
        defer_initial_sync: bool,
    ) -> Self {
        let boot_start = std::time::Instant::now();
        let backend = Box::new(GpuiSurfaceBackend::for_os(std::env::consts::OS, kiosk_tv));
        let mut shell = DesktopShell::new(backend, kiosk_tv, theme_id);
        shell.set_theme(theme_id, cvd_safe);
        let has_state_dir = state_dir.is_some();
        let mut status_message = if let Some(dir) = state_dir {
            shell.attach_daemon(dir);
            if defer_initial_sync {
                "Connecting to srxd...".to_owned()
            } else {
                match shell.sync_daemon() {
                    Ok(state) => format!(
                        "Synced srxd: {} worktrees, {} sessions.",
                        state.worktrees.len(),
                        state.sessions.len()
                    ),
                    Err(_) => "Daemon offline. Click Refresh to retry.".to_owned(),
                }
            }
        } else {
            "No daemon path set. Pass --state-dir to connect.".to_owned()
        };

        let primary_workspace_root = workspace_root.clone();
        let mut workspace = WorkspaceWorkbenchState::new(workspace_root);
        let mut zed_delta = ZedDeltaWorkbench::default();
        if let Some(root) = workspace.root.clone() {
            let _ = zed_delta.load_workspace_zed_configs(&root);
            if !defer_initial_sync {
                match workspace.rescan() {
                    Ok(count) => {
                        if status_message.starts_with("No daemon path set.") {
                            status_message = format!("Indexed {count} workspace files.");
                        }
                    }
                    Err(err) => {
                        status_message = format!("Workspace scan failed: {err}");
                    }
                }
            }
        }

        let selected_worktree = shell.live_state().worktrees.first().map(|w| w.id.clone());
        let selected_run = shell.live_state().runs.first().map(|r| r.id.clone());
        let selected_session = shell
            .live_state()
            .sessions
            .first()
            .map(|s| s.session_id.clone());

        let state_dir_owned = shell.daemon_state_dir();
        let repo_root_hash =
            compute_repo_root_hash(workspace.root.as_deref(), state_dir_owned.as_deref());
        // Recover dirty editor drafts that a previous quit, or the periodic tick before a crash,
        // wrote to the per-workspace hot-exit journal. Restore once at boot and keep the journal
        // until the next quit saves or clears it (design/sublime.md FF-176). The read is one
        // capped manifest file, small enough not to delay frame 0.
        let hotexit_owner_lock = srx_sys::AdvisoryFileLock::new();
        let (hotexit_dir, hotexit_profile, hotexit_owned, hotexit_is_owner) =
            if let Some(sd) = state_dir_owned.as_deref() {
                let dir = desktop_editor_hot_exit_dir(sd, workspace.root.as_deref());
                let profile = desktop_editor_hot_exit_profile(workspace.root.as_deref());
                // Only the owner restores at boot, so a second live window never adopts the first
                // window's unsaved drafts. A lockless filesystem restores as before (no draft loss).
                let is_owner = !matches!(
                    desktop_hotexit_try_own(&hotexit_owner_lock, &dir),
                    HotExitOwner::NotOwned
                );
                let mut owned = BTreeSet::new();
                if is_owner {
                    owned = workspace.restore_hot_exit_owned(&dir).unwrap_or_default();
                    let recovered = owned.len();
                    if recovered > 0 {
                        // Show the first recovered draft so the user sees it at once.
                        if workspace.active_doc.is_none()
                            && let Some(first) = workspace.open_docs.keys().next().cloned()
                        {
                            workspace.activate_open_doc(&first);
                        }
                        status_message = format!(
                            "Recovered {recovered} unsaved draft{} from the last session.",
                            if recovered == 1 { "" } else { "s" }
                        );
                    }
                }
                (Some(dir), profile, owned, is_owner)
            } else {
                (
                    None,
                    "desktop-editor:default".to_owned(),
                    BTreeSet::new(),
                    false,
                )
            };
        let mut layout_v2 = WorkbenchLayoutV2::default_for_repo(repo_root_hash);
        let mut layout_migration_outcome = "default";
        let quota_panel = QuotaPanelStateV1::default();
        if let Some(dir) = shell.daemon_state_dir() {
            let v2_path = dir.join(WORKBENCH_LAYOUT_V2_FILENAME);
            let v2_existed = v2_path.exists();
            if let Ok(outcome) = load_or_migrate_workbench_layout_v2(
                &v2_path,
                Some(&dir.join(WORKBENCH_LAYOUT_FILENAME)),
                repo_root_hash,
            ) {
                layout_migration_outcome = if outcome.rotated_corrupt {
                    "rotated_corrupt"
                } else if outcome.migrated_from_v1 {
                    "migrated_v1"
                } else if v2_existed {
                    "loaded_v2"
                } else {
                    "default"
                };
                layout_v2 = outcome.layout;
            }
        }
        let target_mode = if layout_v2.workspace_mode == "ide_full" {
            WorkspaceMode::IdeFull
        } else {
            WorkspaceMode::ThreadFirst
        };
        shell.sync_layout_mode(target_mode);
        let active_drawer_tool = match layout_v2.active_drawer_tool.as_str() {
            "plugins" => srx_kit::ToolId::Plugins,
            "background_tasks" => srx_kit::ToolId::BackgroundTasks,
            "block_stack" => srx_kit::ToolId::BlockStack,
            "browser" => srx_kit::ToolId::Browser,
            "media" => srx_kit::ToolId::Media,
            _ => srx_kit::ToolId::Review,
        };
        let bottom_drawer_tab = srx_kit::BottomPanelTab::Terminal;
        shell.ide_mut().settings_search = srx_kit::SettingsSearchModel::new(vec![
            srx_kit::SettingSchemaItem {
                key: "editor.minimap.enabled".to_owned(),
                title: "Minimap Enabled".to_owned(),
                description: "Show compact minimap overview strip in the code pane.".to_owned(),
                default_value: srx_kit::SettingValue::Bool(true),
                security_sensitive: false,
            },
            srx_kit::SettingSchemaItem {
                key: "breadcrumbs.enabled".to_owned(),
                title: "Breadcrumbs Enabled".to_owned(),
                description: "Show file path breadcrumb navigation bar.".to_owned(),
                default_value: srx_kit::SettingValue::Bool(true),
                security_sensitive: false,
            },
            srx_kit::SettingSchemaItem {
                key: "editor.stickyScroll.enabled".to_owned(),
                title: "Sticky Scroll Enabled".to_owned(),
                description: "Pin enclosing scope headers at top of viewport.".to_owned(),
                default_value: srx_kit::SettingValue::Bool(true),
                security_sensitive: false,
            },
            srx_kit::SettingSchemaItem {
                key: "editor.wordWrap".to_owned(),
                title: "Word Wrap".to_owned(),
                description: "Wrap long editor lines to fit viewport width.".to_owned(),
                default_value: srx_kit::SettingValue::Bool(false),
                security_sensitive: false,
            },
            srx_kit::SettingSchemaItem {
                key: "editor.trimTrailingWhitespaceOnSave".to_owned(),
                title: "Trim Trailing Whitespace on Save".to_owned(),
                description: "Strip trailing spaces and tabs before writing files to disk."
                    .to_owned(),
                default_value: srx_kit::SettingValue::Bool(false),
                security_sensitive: false,
            },
            srx_kit::SettingSchemaItem {
                key: "editor.ensureNewlineAtEofOnSave".to_owned(),
                title: "Ensure Final Newline on Save".to_owned(),
                description: "Append a matching line ending when saving non-empty files."
                    .to_owned(),
                default_value: srx_kit::SettingValue::Bool(false),
                security_sensitive: false,
            },
            srx_kit::SettingSchemaItem {
                key: "security.workspace.trust.enabled".to_owned(),
                title: "Workspace Trust".to_owned(),
                description: "Fail-closed trust gate (cannot be weakened by workspace settings)."
                    .to_owned(),
                default_value: srx_kit::SettingValue::Bool(true),
                security_sensitive: true,
            },
        ]);
        shell.ide_mut().keybindings_editor = srx_kit::KeybindingEditorModel::new(vec![
            srx_kit::KeybindingEditorRow {
                command_id: "workbench.action.showCommands".to_owned(),
                key_chord: "Cmd+K".to_owned(),
                when_clause: None,
                source: "default".to_owned(),
                is_removal: false,
            },
            srx_kit::KeybindingEditorRow {
                command_id: "workbench.action.toggleSidebarVisibility".to_owned(),
                key_chord: "Cmd+B".to_owned(),
                when_clause: None,
                source: "default".to_owned(),
                is_removal: false,
            },
            srx_kit::KeybindingEditorRow {
                command_id: "workbench.action.togglePanel".to_owned(),
                key_chord: "Cmd+J".to_owned(),
                when_clause: None,
                source: "default".to_owned(),
                is_removal: false,
            },
            srx_kit::KeybindingEditorRow {
                command_id: "workbench.action.openSettings".to_owned(),
                key_chord: "Cmd+,".to_owned(),
                when_clause: None,
                source: "default".to_owned(),
                is_removal: false,
            },
            srx_kit::KeybindingEditorRow {
                command_id: "workbench.action.splitEditor".to_owned(),
                key_chord: "Cmd+\\".to_owned(),
                when_clause: None,
                source: "default".to_owned(),
                is_removal: false,
            },
            srx_kit::KeybindingEditorRow {
                command_id: "sharbh.approval.toggleCapsule".to_owned(),
                key_chord: "Alt+A".to_owned(),
                when_clause: None,
                source: "default".to_owned(),
                is_removal: false,
            },
        ]);

        let daemon_wakeup = std::sync::Arc::new(WakeupFlag::default());
        let bg_ipc = BgIpcDispatcher::new(std::sync::Arc::clone(&daemon_wakeup));
        #[cfg(not(any(test, feature = "gpui-headless")))]
        let (user_surface_config_path, workbench_surface_cfg) = {
            let path = crate::gpui::tabs::default_user_surface_config_path();
            let cfg = path
                .as_deref()
                .and_then(|p| crate::state::load_user_surface_config(p).ok())
                .unwrap_or_default();
            (path, cfg)
        };
        #[cfg(any(test, feature = "gpui-headless"))]
        let (user_surface_config_path, workbench_surface_cfg) =
            (None, crate::state::UserSurfaceConfig::default());
        let mut minimal_shell = srx_kit::MinimalShellState::new();
        minimal_shell.set_posture(workbench_surface_cfg.chrome_posture);
        let tab_strip = srx_kit::TabStripState {
            orientation: workbench_surface_cfg.tabs_orientation,
            visibility: if workbench_surface_cfg.tabs_auto_hide {
                srx_kit::TabStripVisibility::AutoHide
            } else {
                srx_kit::TabStripVisibility::Pinned
            },
            kiosk_tv,
            ..srx_kit::TabStripState::default()
        };
        let chat_wakeup_flag = std::sync::Arc::clone(&daemon_wakeup);
        let chat_stream = crate::gpui::chat_stream::ChatStreamCoordinator::new(
            crate::gpui::chat_stream::CHAT_COALESCE_DEFAULT_MS,
            Some(std::sync::Arc::new(move || chat_wakeup_flag.notify())),
        );
        let chat_timeline_root = workspace
            .root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut chat_composer_model = crate::gpui::composer::ComposerModel::new();
        chat_composer_model.set_send_on_enter(workbench_surface_cfg.send_on_enter);
        let boot_ms = u64::try_from(boot_start.elapsed().as_millis()).unwrap_or(0);
        shell.record_shell_boot_telemetry(boot_ms, boot_ms, layout_migration_outcome);

        let mut view = Self {
            shell,
            active_stage_overlay: None,
            primary_workspace_root,
            selected_worktree,
            prefer_main_repo: false,
            selected_run,
            selected_session,
            session_cursors: BTreeMap::new(),
            session_cursor_trackers: BTreeMap::new(),
            terminal_emulators: BTreeMap::new(),
            terminal_drawer_open: layout_v2.terminal_drawer_open,
            terminal_drawer_expanded: false,
            sidebar_collapsed: layout_v2.rail_collapsed,
            rail_width_px: layout_v2.rail_width_px,
            inspector_width_px: layout_v2.drawer_width_px,
            open_tabs: Vec::new(),
            closed_tabs: Vec::new(),
            nav_history: srx_kit::NavHistory::default(),
            nav_jumping: false,
            terminal_split_axis: srx_kit::PaneSplitAxis::Horizontal,
            terminal_maximized: false,
            split_ratio: layout_v2.split_ratio,
            active_resize: None,
            resize_origin_px: 0.0,
            resize_start_val: 0.0,
            center_stage_size_px: (900.0, 600.0),
            inspector_open: layout_v2.drawer_open,
            review_sub_tab: ReviewSubTab::Diff,
            review_proof: crate::gpui::review::DesktopReviewProofState::default(),
            quota_panel,
            quota_override_scope: QuotaOverrideScope::default(),
            rotation_notice: None,
            last_active_account: None,
            bottom_drawer_tab,
            minimap_visible: true,
            word_wrap: false,
            rulers: vec![80],
            default_tab_size: 4,
            default_use_spaces: true,
            trim_trailing_whitespace_on_save: false,
            ensure_newline_at_eof_on_save: false,
            breadcrumbs_visible: true,
            sticky_scroll_visible: true,
            outline_visible: false,
            multi_diff_visible: false,
            preview_mode: crate::subsystems::PreviewSurfaceMode::Markdown,
            show_boilerplate_hunks: false,
            palette_open: false,
            palette_query: String::new(),
            palette_selected: 0,
            quick_open_selected: 0,
            settings_open: false,
            settings_section: SettingsSection::Appearance,
            morph_popover_open: false,
            identity_popover_open: false,
            settings_scope: srx_kit::SettingScope::UserGlobal,
            settings_modified_only: false,
            settings_raw_view: false,
            keybindings_query: String::new(),
            vscode_import_summary: None,
            problems_filter_severity: 0,
            centered_layout_enabled: false,
            distraction_free: false,
            keymap_preset: srx_kit::KeymapPreset::Cua,
            imported_sublime_rules: Vec::new(),
            imported_sublime_snippets: Vec::new(),
            imported_sublime_color_scheme: None,
            last_sublime_import_report: None,
            pending_chord: srx_kit::PendingChord::new(1500),
            ui_density: if kiosk_tv {
                srx_kit::density::UiDensity::Comfortable
            } else {
                srx_kit::CANONICAL_SURFACE_DEFAULTS.density
            },
            pending_deferred_sync: defer_initial_sync,
            approval_capsule_open: false,
            approval_esc_hint_visible: false,
            approval_selected: 0,
            approval_dwell_started_at: None,
            ime_state: crate::gpui::input::TextInputImeState::default(),
            term_selection: None,
            term_dragging: false,
            editor_dragging: false,
            context_menu: None,
            inline_hunk_preview: None,
            editor_drag_granularity: 1,
            editor_drag_anchor_span: None,
            editor_text_origin_x_px: Rc::new(Cell::new(None)),
            term_scroll_accum_px: 0.0,
            last_term_dims: BTreeMap::new(),
            last_term_bounds: None,
            last_term_bounds_cell: Rc::new(Cell::new(None)),
            last_term_metrics_cell: Rc::new(Cell::new((
                crate::gpui::tokens::TERM_CELL_W_APPROX,
                crate::gpui::tokens::TERM_LINE_H,
            ))),
            term_render_cache: Rc::new(RefCell::new(crate::gpui::pty::TerminalRenderCache::new())),
            code_decoration_cache: Rc::new(RefCell::new(
                crate::gpui::code::LineDecorationCache::new(),
            )),
            pending_term_resize_seq: 0,
            pending_term_resize_dims: None,
            term_resize_task: None,
            terminal_height_px: layout_v2.terminal_height_px,
            repo_root_hash,
            daemon_worker: None,
            quota_event_sub: None,
            ui_event_sub: None,
            last_quota_push_rev: 0,
            last_discovery_push_epoch: 0,
            last_usage_rollup_push_epoch: 0,
            daemon_wakeup,
            bg_ipc,
            daemon_req_seq: 0,
            daemon_worker_drain_task: None,
            raster_cache: crate::media::RasterLruCache::new(),
            raster_decode_task: None,
            rail_scroll: ScrollHandle::new(),
            code_scroll: UniformListScrollHandle::new(),
            diff_scroll: UniformListScrollHandle::new(),
            diff_truncated: false,
            inspector_scroll: ScrollHandle::new(),
            thread_scroll: ScrollHandle::new(),
            collapsed_dirs: BTreeSet::new(),
            activity_bar_view: ActivityBarView::Explorer,
            explorer_selected_path: None,
            explorer_inline_op: None,
            explorer_inline_buf: String::new(),
            explorer_empty_dirs: BTreeSet::new(),
            explorer_scroll: UniformListScrollHandle::new(),
            scm: ScmPanelState {
                branch: workspace
                    .root
                    .as_deref()
                    .and_then(crate::gpui::scm::read_git_head_branch)
                    .unwrap_or_default(),
                ..ScmPanelState::default()
            },
            last_part_flush: PartFlushReport::default(),
            window_dormant: false,
            live_stream_loop_running: false,
            morph_clock_start: std::time::Instant::now(),
            surface_config_path: None,
            tv_disconnected_secs: 0,
            tv_minute_tick: 0,
            prior_input: InputTarget::None,
            streaming_enabled: has_state_dir,
            stream_poll_count: 0,
            selected_hunk_index: 0,
            hunk_headers: BTreeMap::new(),
            last_rejected_patches: Vec::new(),
            last_map: None,
            last_work_dispatch: None,
            last_loop_start: None,
            plan_mermaid: None,
            plan_layout: None,
            plan_direction_lr: false,
            plan_items: Vec::new(),
            selected_plan_key: None,
            selected_plan_detail: None,
            last_index_status: None,
            outliner: crate::gpui::outliner::DesktopOutlinerState::default(),
            last_verify_status: None,
            last_verify_self_test: None,
            last_relay_status: None,
            last_relay_probe: None,
            last_mcp_status: None,
            protocol_surface: srx_proto::ProtocolSurfaceState::default(),
            last_mcp_probe: None,
            last_mcp_grants: Vec::new(),
            last_mcp_call: None,
            active_report_draft: None,
            active_report_validation: None,
            workspace,
            oc: crate::opencode_desk::OpenCodeDeskState::default(),
            ide_assist: DesktopIdeAssistState::default(),
            browser_tool: DesktopBrowserToolState::default(),
            active_spaces: Vec::new(),
            spaces_status: String::new(),
            tasks_tool: DesktopTasksToolState::default(),
            settings_desk: DesktopSettingsDeskState::default(),
            eval_gate: srx_kit::EvalGateView::default(),
            zed_prediction: EditPredictionController::default(),
            zed_inline: InlineAssistantController::default(),
            zed_agent: AgentPanelController::default(),
            zed_dap: DapWorkbenchModel::default(),
            zed_repl: ReplWorkbenchModel::default(),
            zed_remote: RemoteWorkbenchModel::default(),
            zed_extensions: ExtensionWorkbenchModel::default(),
            zed_collab: CollabWorkbenchModel::new("local-peer"),
            active_lsp_languages: std::collections::BTreeSet::new(),
            lsp_open_docs: std::sync::Arc::default(),
            lsp_version: 0,
            lsp_code_actions_guard: None,
            pending_thread_join: None,
            last_orca_mailbox: Vec::new(),
            last_orca_dispatches: Vec::new(),
            orca_mailbox_composer_open: false,
            orca_mailbox_recipient: "@all".to_owned(),
            orca_mailbox_draft: String::new(),
            orca_task_composer_open: false,
            orca_task_draft: String::new(),
            orca_gate_composer_open: false,
            orca_gate_draft: String::new(),
            deep_link_guard: crate::security::DeepLinkGuard::new(),
            zed_delta,
            roam: crate::roam::RoamDesktopState {
                kiosk_tv,
                ..crate::roam::RoamDesktopState::default()
            },
            active_input: InputTarget::None,
            editor_line_buf: String::new(),
            editor_find_buf: String::new(),
            editor_replace_buf: String::new(),
            editor_find_case_sensitive: false,
            editor_find_whole_word: false,
            editor_find_regex: false,
            editor_replace_preserve_case: true,
            editor_clipboard: None,
            editor_clipboard_history: Vec::new(),
            session_input_buf: String::new(),
            focus_handle: None,
            status_toast_last_seen: status_message.clone(),
            status_toast_shown_at_ms: None,
            status_toast_dismissed: false,
            status_message,
            worktree_counter: 1,
            run_counter: 1,
            plan_task_counter: 1,
            zen_saved_sidebar_collapsed: None,
            df_saved_chrome: None,
            focus_restore_stack: srx_kit::FocusRestoreStack::new(),
            active_drawer_tool,
            last_bg_tasks: None,
            last_media_stat: None,
            last_media_preview: None,
            media_preview_zoom: 1.0,
            media_pdf_page: 0,
            last_webview_health: None,
            workbench_surface_cfg,
            minimal_shell,
            status_bar_peek_open: false,
            canvas_hint_dismissed: false,
            tab_strip,
            swipe_tracker: crate::gpui::tabs::TwoFingerSwipeTracker::default(),
            edge_hot_zone: crate::gpui::tabs::EdgeHotZoneState::default(),
            chat_stream,
            chat_timeline: crate::gpui::markdown::IncrementalMarkdownDoc::new(chat_timeline_root),
            chat_composer_model,
            chat_backends: Vec::new(),
            selected_backend_id: None,
            chat_egress_tier: srx_proto::EgressTier::AirgapLocal,
            last_chat_error: None,
            last_submitted_prompt: None,
            pending_secret_override: false,
            tab_overflow_open: false,
            approval_beacon_popover_open: false,
            backend_picker_open: false,
            mode_picker_open: false,
            caption_zone_hovered: false,
            window_controls_hovered: false,
            top_hover_watcher_active: false,
            os_prefers_dark: srx_kit::detect_terminal_prefers_dark().unwrap_or(true),
            theme_polarity_pinned: false,
            last_native_titlebar_visible: None,
            win_chrome_fallback: srx_sys::hardware::detect_windows_chrome_fallback(),
            dynamic_type_scale: 1.0,
            terminal_prior_input: InputTarget::None,
            monotonic_origin: std::time::Instant::now(),
            user_surface_config_path,
            chat_backend_driver: None,
            chat_events_rx: None,
            chat_turn_streamed_delta: false,
            platform_subscriptions: Vec::new(),
            hotexit_dir,
            hotexit_profile,
            hotexit_last_signature: None,
            hotexit_owned,
            hotexit_autosave_running: false,
            hotexit_owner_lock,
            hotexit_is_owner,
            direct_surface: None,
        };
        if !defer_initial_sync {
            let live = view.shell.live_state();
            view.oc.threads = live.threads.clone();
            view.oc.thread_checkpoints = live.thread_checkpoints.clone();
            view.oc.thread_queue = live.thread_queue.clone();
            view.oc.active_thread_id = view.oc.threads.first().map(|t| t.id.clone());
        }
        if let Some(dir) = view.shell.daemon_state_dir()
            && view.oc.sessions.is_empty()
        {
            let _ = view.hydrate_session_headers_from_path(&dir.join(SESSION_HEADERS_FILENAME));
        }
        if let Some(ws_root) = view.workspace.root.clone()
            && crate::gpui::outliner::DesktopOutlinerState::is_marked_vault(&ws_root)
        {
            view.outliner.vault_root = Some(ws_root);
            view.outliner.sync_vault_settings();
        }
        view
    }
}

impl Render for SharbhDesktopView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let _ = self.flush_render_parts();
        // Arm the editor hot-exit autosave on edits. render never runs at rest, and the loop
        // self-terminates when idle, so an idle window does no periodic draft writes.
        self.arm_hotexit_autosave(cx);
        if self.shell.is_kiosk_tv() {
            let win_size = window.bounds().size;
            let mut root = div()
                .id("sharbh-tv-kiosk-root")
                .debug_selector(|| "sharbh-tv-kiosk-root".to_owned())
                .size_full()
                .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                    let ks = &event.keystroke;
                    if this.handle_key_input_full(
                        &ks.key,
                        ks.key_char.as_deref(),
                        ks.modifiers.control,
                        ks.modifiers.platform,
                        ks.modifiers.shift,
                        ks.modifiers.alt,
                    ) {
                        cx.notify();
                    }
                }))
                .child(crate::gpui::kiosk::render_tv_wallboard(
                    self,
                    (f32::from(win_size.width), f32::from(win_size.height)),
                    cx,
                ));
            if let Some(handle) = &self.focus_handle {
                root = root.track_focus(handle);
            }
            return root.into_any_element();
        }
        let frame_start = std::time::Instant::now();
        let prev_profile = self.shell.morph_engine.active_profile();
        let theme_id = self.shell.theme_ref();
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let sash_line = crate::gpui::tokens::surface_divider_ref(theme_id, chrome);
        let blur_active = self.shell.active_effect_intent().blur_enabled
            && !theme_id.is_high_contrast()
            && !theme_id.true_black_canvas();
        let center = crate::gpui::stage::render_center_stage(self, chrome, sash_line, cx);

        let mut root = div()
            .id("sharbh-desktop-root")
            .debug_selector(|| "sharbh-desktop-root".to_owned())
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .when(!blur_active, |el| el.bg(rgba8_to_gpui(chrome.bg_canvas)))
            .text_color(rgba8_to_gpui(chrome.fg_primary))
            .when(
                self.shell.font_profile().effective != DesktopFontProfile::SystemNative,
                |el| el.font_family(SharedString::from(self.shell.font_profile().ui_family)),
            )
            .on_hover(cx.listener(|this, hovered: &bool, window, cx| {
                if !hovered && (this.window_controls_hovered || this.caption_zone_hovered) {
                    let pos = window.mouse_position();
                    let vp = window.viewport_size();
                    let in_macos_top_band = cfg!(target_os = "macos")
                        && this.window_controls_hovered
                        && f32::from(pos.x) >= 0.0
                        && f32::from(pos.x) <= f32::from(vp.width)
                        && f32::from(pos.y) >= 0.0
                        && f32::from(pos.y) <= 44.0;
                    if !in_macos_top_band {
                        this.window_controls_hovered = false;
                        this.caption_zone_hovered = false;
                        this.top_hover_watcher_active = false;
                        cx.notify();
                    } else if !this.top_hover_watcher_active {
                        this.top_hover_watcher_active = true;
                        cx.spawn_in(
                            window,
                            async move |this: gpui::WeakEntity<Self>,
                                        cx: &mut gpui::AsyncWindowContext| {
                                for _ in 0..240 {
                                    cx.background_executor()
                                        .timer(std::time::Duration::from_millis(150))
                                        .await;
                                    let keep_watching = this.update_in(cx, |view, window, cx| {
                                        if !view.window_controls_hovered
                                            && !view.caption_zone_hovered
                                        {
                                            view.top_hover_watcher_active = false;
                                            return false;
                                        }
                                        let pos = window.mouse_position();
                                        let vp = window.viewport_size();
                                        let in_top_band = f32::from(pos.x) >= 0.0
                                            && f32::from(pos.x) <= f32::from(vp.width)
                                            && f32::from(pos.y) >= 0.0
                                            && f32::from(pos.y) <= 44.0;
                                        if in_top_band {
                                            true
                                        } else {
                                            view.window_controls_hovered = false;
                                            view.caption_zone_hovered = false;
                                            view.top_hover_watcher_active = false;
                                            cx.notify();
                                            false
                                        }
                                    });
                                    if !matches!(keep_watching, Ok(true)) {
                                        break;
                                    }
                                }
                                let _ = this.update(cx, |view, _| {
                                    view.top_hover_watcher_active = false;
                                });
                            },
                        )
                        .detach();
                    }
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseDownEvent, _, cx| {
                    this.shell.focus_modality = srx_kit::FocusModality::Pointer;
                    if this.close_context_menu() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                let mut dirty = this.update_resize(ev.position);
                if this.update_window_controls_hover(f32::from(ev.position.y)) {
                    dirty = true;
                }
                if this.shell.layout.mode == WorkspaceMode::ThreadFirst {
                    let (pos, revealed_extent) = match this.tab_strip.orientation {
                        srx_kit::TabStripOrientation::Horizontal => {
                            (f32::from(ev.position.y), 44.0)
                        }
                        srx_kit::TabStripOrientation::Vertical => {
                            let pos = if this.project_panel_on_right() {
                                (f32::from(window.bounds().size.width) - f32::from(ev.position.x))
                                    .max(0.0)
                            } else {
                                f32::from(ev.position.x)
                            };
                            (pos, this.rail_width_px + 8.0)
                        }
                    };
                    let now_ms = this.monotonic_origin.elapsed().as_millis() as u64;
                    this.sync_tab_strip_guards();
                    if this.edge_hot_zone.update_pointer_with_revealed_extent(
                        pos,
                        revealed_extent,
                        now_ms,
                        cfg!(target_os = "macos"),
                        window.is_fullscreen(),
                        &mut this.tab_strip,
                    ) {
                        dirty = true;
                    }
                }
                if dirty {
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseUpEvent, _, cx| {
                    let mut dirty = this.finish_resize();
                    if this.term_dragging {
                        this.term_dragging = false;
                        dirty = true;
                    }
                    if this.finish_editor_drag() {
                        dirty = true;
                    }
                    if dirty {
                        cx.notify();
                    }
                }),
            )
            .on_scroll(cx.listener(|this, ev: &gpui::ScrollEvent, _, cx| {
                if this.workbench_surface_cfg.gestures_enabled {
                    let delta = ev.delta.pixel_delta(gpui::px(18.0));
                    let decision =
                        this.apply_tab_strip_scroll(f32::from(delta.x), f32::from(delta.y));
                    if decision != srx_kit::SwipeDecision::Ignore {
                        cx.notify();
                    }
                }
            }))
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                let ks = &event.keystroke;
                // Smart clipboard handling inside focused editor canvas.
                if this.active_input == InputTarget::EditorCanvas
                    && (ks.modifiers.platform || ks.modifiers.control)
                    && !ks.modifiers.alt
                {
                    let lk = ks.key.to_ascii_lowercase();
                    if ks.modifiers.shift && lk == "v" {
                        let raw = cx.read_from_clipboard().and_then(|c| c.text());
                        let res = this.paste_and_indent_editor_clipboard(raw.as_deref());
                        this.apply_action_status(res);
                        cx.notify();
                        return;
                    }
                    if !ks.modifiers.shift && lk == "c" {
                        if let Some(text) = this.copy_editor_selection() {
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                            cx.notify();
                            return;
                        }
                    } else if !ks.modifiers.shift && lk == "x" {
                        match this.cut_editor_selection() {
                            Ok(Some(text)) => {
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                            }
                            Ok(None) => {}
                            Err(err) => this.apply_action_status(Err(err)),
                        }
                        cx.notify();
                        return;
                    } else if !ks.modifiers.shift && lk == "v" {
                        let raw = cx.read_from_clipboard().and_then(|c| c.text());
                        let res = this.paste_editor_clipboard(raw.as_deref());
                        this.apply_action_status(res);
                        cx.notify();
                        return;
                    }
                }
                // Smart macOS clipboard handling inside focused terminal pane.
                if this.active_input == InputTarget::TerminalLive
                    && ks.modifiers.platform
                    && !ks.modifiers.control
                {
                    let lk = ks.key.to_ascii_lowercase();
                    if lk == "c" {
                        if let Some(text) = this.copy_terminal_selection() {
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                            cx.stop_propagation();
                            cx.notify();
                            return;
                        }
                    } else if lk == "v"
                        && let Some(raw) = cx.read_from_clipboard().and_then(|c| c.text())
                    {
                        let res = this.paste_into_terminal(&raw);
                        this.apply_action_status(res);
                        cx.stop_propagation();
                        cx.notify();
                        return;
                    }
                }
                if this.active_input == InputTarget::TerminalLive
                    && this.consume_terminal_ime_dedup(ks.key_char.as_deref())
                {
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                // Smart clipboard handling inside focused chat composer.
                if this.active_input == InputTarget::ChatComposer
                    && (ks.modifiers.platform || ks.modifiers.control)
                    && !ks.modifiers.shift
                    && !ks.modifiers.alt
                {
                    let lk = ks.key.to_ascii_lowercase();
                    if lk == "c" {
                        if !this.oc.chat_composer.input.is_empty() {
                            cx.write_to_clipboard(ClipboardItem::new_string(
                                this.oc.chat_composer.input.clone(),
                            ));
                            cx.notify();
                            return;
                        }
                    } else if lk == "v"
                        && let Some(raw) = cx.read_from_clipboard().and_then(|c| c.text())
                    {
                        let res = this.paste_into_chat_composer(&raw).map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                        return;
                    }
                }
                if this.handle_key_input_full(
                    &ks.key,
                    ks.key_char.as_deref(),
                    ks.modifiers.control,
                    ks.modifiers.platform,
                    ks.modifiers.shift,
                    ks.modifiers.alt,
                ) {
                    cx.stop_propagation();
                    cx.notify();
                }
            }));
        if let Some(handle) = &self.focus_handle {
            root = root.track_focus(handle);
        }

        let viewport_w_f32 = f32::from(window.bounds().size.width);
        let viewport_w_u32 = viewport_w_f32.max(0.0).round() as u32;
        let viewport_h_u32 = f32::from(window.bounds().size.height).max(0.0).round() as u32;
        if viewport_w_u32 >= 320 {
            let _ = self.shell.update_viewport_width(viewport_w_u32);
        }
        let clamped_docks = srx_kit::clamp_dock_widths(
            viewport_w_u32,
            !self.sidebar_collapsed,
            self.rail_width_px.max(0.0).round() as u32,
            self.inspector_open,
            self.inspector_width_px.max(0.0).round() as u32,
            4,
            srx_kit::MIN_CENTER_STAGE_WIDTH_PX,
        );
        let center = div()
            .id("center-stage")
            .debug_selector(|| "center-stage".to_owned())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .when(
                !blur_active || self.shell.chrome_opacity_effective_pct >= 100,
                |el| el.bg(rgba8_to_gpui(chrome.bg_recessed)),
            )
            .child(center);
        let _ = self.drain_chat_stream_into_timeline();
        let show_rail = if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
            match self.tab_strip.orientation {
                srx_kit::TabStripOrientation::Vertical => {
                    !self.sidebar_collapsed
                        && self.tab_strip.visibility == srx_kit::TabStripVisibility::Pinned
                        && !clamped_docks.rail_collapsed
                }
                srx_kit::TabStripOrientation::Horizontal => {
                    !self.sidebar_collapsed
                        && self.tab_strip.visibility == srx_kit::TabStripVisibility::Pinned
                        && !clamped_docks.rail_collapsed
                }
            }
        } else {
            !self.sidebar_collapsed && !clamped_docks.rail_collapsed
        };
        let dock_right = self.project_panel_on_right();
        let show_inspector = self.inspector_open && !clamped_docks.inspector_collapsed;
        let mut middle = div()
            .relative()
            .flex()
            .flex_row()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .p(px(4.0))
            .when(!blur_active, |el| el.bg(rgba8_to_gpui(chrome.bg_recessed)));
        if dock_right {
            if show_inspector {
                middle = middle
                    .child(crate::gpui::inspector::render_inspector(
                        self,
                        clamped_docks.inspector_px as f32,
                        cx,
                    ))
                    .child(crate::gpui::splits::render_vertical_sash(
                        "sash-inspector",
                        crate::gpui::splits::ResizeHandle::Inspector,
                        self.active_resize == Some(crate::gpui::splits::ResizeHandle::Inspector),
                        chrome.accent_primary,
                        sash_line,
                        cx,
                    ));
            }
            middle = middle.child(center);
            if show_rail {
                middle = middle
                    .child(crate::gpui::splits::render_vertical_sash(
                        "sash-rail",
                        crate::gpui::splits::ResizeHandle::Rail,
                        self.active_resize == Some(crate::gpui::splits::ResizeHandle::Rail),
                        chrome.accent_primary,
                        sash_line,
                        cx,
                    ))
                    .child(crate::gpui::rail::render_rail(
                        self,
                        clamped_docks.rail_px as f32,
                        cx,
                    ));
            }
        } else {
            if show_rail {
                middle = middle
                    .child(crate::gpui::rail::render_rail(
                        self,
                        clamped_docks.rail_px as f32,
                        cx,
                    ))
                    .child(crate::gpui::splits::render_vertical_sash(
                        "sash-rail",
                        crate::gpui::splits::ResizeHandle::Rail,
                        self.active_resize == Some(crate::gpui::splits::ResizeHandle::Rail),
                        chrome.accent_primary,
                        sash_line,
                        cx,
                    ));
            }
            middle = middle.child(center);
            if show_inspector {
                middle = middle
                    .child(crate::gpui::splits::render_vertical_sash(
                        "sash-inspector",
                        crate::gpui::splits::ResizeHandle::Inspector,
                        self.active_resize == Some(crate::gpui::splits::ResizeHandle::Inspector),
                        chrome.accent_primary,
                        sash_line,
                        cx,
                    ))
                    .child(crate::gpui::inspector::render_inspector(
                        self,
                        clamped_docks.inspector_px as f32,
                        cx,
                    ));
            }
        }
        for overlay in crate::gpui::stage::render_stage_floating_overlays(
            self,
            window.is_fullscreen(),
            viewport_w_f32,
            clamped_docks.rail_px,
            theme_id,
            chrome,
            sash_line,
            cx,
        ) {
            middle = middle.child(overlay);
        }

        self.sync_tab_strip_guards();
        let render_now_ms = self.monotonic_origin.elapsed().as_millis() as u64;
        self.sync_status_toast(render_now_ms);
        let chrome_policy = self.resolved_chrome_policy();
        let win_chrome = crate::gpui::chrome::WindowChromeState::from_window(window);
        let top_bar_hovered = self.window_controls_hovered || self.caption_zone_hovered;
        let top_bar_auto_hide = chrome_policy.mask.hide_top_bar
            && self.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide;
        let resting_canvas_strip = top_bar_auto_hide
            && !self.tab_strip.revealed
            && !top_bar_hovered
            && !self.approval_beacon_popover_open
            && !self.tab_overflow_open;
        let top_win_controls = self.resolved_window_controls(
            win_chrome.platform,
            win_chrome.decorations,
            win_chrome.is_fullscreen,
            !resting_canvas_strip,
        );
        let native_titlebar_visible =
            win_chrome.is_fullscreen || top_win_controls.reserve_macos_traffic_lights;
        if self.last_native_titlebar_visible != Some(native_titlebar_visible) {
            window.set_native_titlebar_visibility(native_titlebar_visible);
            self.last_native_titlebar_visible = Some(native_titlebar_visible);
        }
        let raw_lock_active =
            (chrome_policy.pin_reasons & srx_kit::Zone0PinReason::PtyRawLockActive.bit()) != 0;
        let show_top_chrome = !self.distraction_free;
        let overlay_top_chrome = show_top_chrome && top_bar_auto_hide;
        if show_top_chrome && !overlay_top_chrome {
            if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
                let (tabs, active_idx) = crate::gpui::tabs::build_top_bar_tabs(&self.oc);
                root = root.child(crate::gpui::tabs::render_integrated_top_bar(
                    self,
                    viewport_w_f32,
                    win_chrome,
                    self.tab_strip.orientation,
                    &tabs,
                    active_idx,
                    cx,
                ));
            } else {
                root = root.child(crate::gpui::chrome::render_titlebar(
                    self,
                    win_chrome,
                    viewport_w_f32,
                    cx,
                ));
            }
        }
        root = root.child(middle);
        if overlay_top_chrome {
            let top_overlay = if resting_canvas_strip {
                crate::gpui::chrome::render_canvas_drag_strip(
                    self,
                    win_chrome,
                    viewport_w_f32,
                    &chrome_policy,
                    cx,
                )
                .into_any_element()
            } else if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
                let (tabs, active_idx) = crate::gpui::tabs::build_top_bar_tabs(&self.oc);
                crate::gpui::tabs::render_integrated_top_bar(
                    self,
                    viewport_w_f32,
                    win_chrome,
                    self.tab_strip.orientation,
                    &tabs,
                    active_idx,
                    cx,
                )
                .into_any_element()
            } else {
                crate::gpui::chrome::render_titlebar(self, win_chrome, viewport_w_f32, cx)
                    .into_any_element()
            };
            root = root.child(
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .right_0()
                    .child(top_overlay),
            );
        }
        if !self.distraction_free {
            let show_turn0_hint = chrome_policy.mask.hide_status_bar
                && !self.status_bar_peek_open
                && !raw_lock_active
                && self.should_show_canvas_turn0_hint(&chrome_policy, raw_lock_active);
            let toast_right_px = if show_turn0_hint && viewport_w_u32 >= 900 {
                272.0
            } else {
                12.0
            };
            let toast_bottom_px = if show_turn0_hint && viewport_w_u32 < 900 {
                36.0
            } else {
                8.0
            };
            if !chrome_policy.mask.hide_status_bar {
                root = root.child(crate::gpui::chrome::render_status_bar(
                    self,
                    viewport_w_u32,
                    cx,
                ));
            } else if self.status_bar_peek_open || raw_lock_active {
                root = root.child(div().absolute().bottom_0().left_0().right_0().child(
                    crate::gpui::chrome::render_status_bar(self, viewport_w_u32, cx),
                ));
            } else if show_turn0_hint {
                root = root.child(
                    div()
                        .absolute()
                        .bottom(px(8.0))
                        .right(px(12.0))
                        .child(crate::gpui::chrome::render_canvas_turn0_hint_chip(self, cx)),
                );
            }
            if chrome_policy.mask.hide_status_bar
                && !self.status_bar_peek_open
                && !raw_lock_active
                && let Some(toast_msg) = self.active_status_toast(render_now_ms, true)
            {
                root = root.child(
                    div()
                        .absolute()
                        .bottom(px(toast_bottom_px))
                        .right(px(toast_right_px))
                        .child(crate::gpui::chrome::render_transient_status_toast(
                            self, toast_msg, cx,
                        )),
                );
            }
            if chrome_policy.mask.hide_status_bar
                && !self.status_bar_peek_open
                && let Some(pause_label) = self.shell.fx_pause_chip_label()
            {
                root = root.child(
                    div()
                        .id("transient-fx-pause-toast")
                        .debug_selector(|| "transient-fx-pause-toast".to_owned())
                        .absolute()
                        .bottom(px(36.0))
                        .right(px(12.0))
                        .px_2()
                        .py(px(3.0))
                        .rounded(px(6.0))
                        .bg(crate::gpui::tokens::rgba8(
                            self.shell.active_palette().chrome().bg_elevated,
                        ))
                        .border_1()
                        .border_color(crate::gpui::tokens::rgba8(
                            self.shell.active_palette().chrome().status_warn,
                        ))
                        .text_xs()
                        .text_color(crate::gpui::tokens::rgba8(
                            self.shell.active_palette().chrome().status_warn,
                        ))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_morph_popover();
                            cx.notify();
                        }))
                        .child(pause_label),
                );
            }
        }

        for el in self.ime_and_overlay_elements(viewport_w_u32, viewport_h_u32, cx) {
            root = root.child(el);
        }
        if let Some(menu_el) =
            crate::gpui::context_menu::render_context_menu(self, viewport_w_u32, viewport_h_u32, cx)
        {
            root = root.child(menu_el);
        }
        if !self.window_dormant {
            let frame_us = frame_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            let next_intent = self
                .shell
                .record_frame_time_us(frame_us, self.morph_now_ms());
            if next_intent.profile != prev_profile {
                self.mark_region_dirty(PartRegion::StatusBar);
            }
        }
        root.into_any_element()
    }
}

#[cfg(test)]
#[path = "gpui/tests.rs"]
mod tests;
