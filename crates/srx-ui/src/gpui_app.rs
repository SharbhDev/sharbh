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
    MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, QUOTA_PANEL_FILENAME, QuotaPanelStateV1,
    SESSION_HEADERS_FILENAME, WORKBENCH_LAYOUT_FILENAME, WORKBENCH_LAYOUT_V2_FILENAME,
    WorkbenchLayoutV2, load_or_default_quota_panel_file, load_or_migrate_workbench_layout_v2,
};
use crate::terminal::TerminalScreen;
use crate::workspace::WorkspaceWorkbenchState;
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
    UniformListScrollHandle, Window, canvas, div, prelude::*, px, relative,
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
    DesktopBrowserToolState, DesktopIdeAssistState, DesktopSettingsDeskState,
    DesktopTasksToolState, InputTarget, MAX_INPUT_BUF_BYTES, MAX_PARSED_HUNKS,
    MAX_TERMINAL_SCROLLBACK_BYTES, MAX_WORKTREE_DIFF_BYTES, MainStageOverlay, PendingThreadJoin,
    QuotaOverrideScope, ReviewSubTab, RotationNotice, SettingsSection, VsCodeImportUiSummary,
    append_bounded_utf8, compute_repo_root_hash, parse_unified_diff_hunks, rgba8_to_gpui,
};
#[cfg(feature = "gpui-native")]
pub use crate::gpui::window::{
    NativeBenchOptions, run_native_bench, run_native_window, run_native_window_with_fonts,
    run_native_window_with_morph, run_native_window_with_morph_level,
};
pub use crate::gpui::window::{native_backend_label, resolve_native_window_background};

pub struct SharbhDesktopView {
    pub shell: DesktopShell,
    pub active_stage_overlay: Option<MainStageOverlay>,
    pub selected_worktree: Option<String>,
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
    pub(crate) last_quota_push_rev: u64,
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
    pub dynamic_type_scale: f32,
    pub(crate) terminal_prior_input: InputTarget,
    pub(crate) monotonic_origin: std::time::Instant,
    pub(crate) user_surface_config_path: Option<PathBuf>,
    pub(crate) chat_backend_driver: Option<std::sync::Arc<crate::daemon::LiveDaemonBackendDriver>>,
    pub(crate) chat_events_rx: Option<std::sync::mpsc::Receiver<srx_proto::ChatStreamEvent>>,
    #[allow(dead_code)]
    pub(crate) platform_subscriptions: Vec<Subscription>,
}

impl SharbhDesktopView {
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
        let mut layout_v2 = WorkbenchLayoutV2::default_for_repo(repo_root_hash);
        let mut layout_migration_outcome = "default";
        let mut quota_panel = QuotaPanelStateV1::default();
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
            if let Ok(qp) = load_or_default_quota_panel_file(&dir.join(QUOTA_PANEL_FILENAME)) {
                quota_panel = qp;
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
        #[cfg(not(test))]
        let (user_surface_config_path, workbench_surface_cfg) = {
            let path = crate::gpui::tabs::default_user_surface_config_path();
            let cfg = path
                .as_deref()
                .and_then(|p| crate::state::load_user_surface_config(p).ok())
                .unwrap_or_default();
            (path, cfg)
        };
        #[cfg(test)]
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
            selected_worktree,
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
            last_quota_push_rev: 0,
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
            dynamic_type_scale: 1.0,
            terminal_prior_input: InputTarget::None,
            monotonic_origin: std::time::Instant::now(),
            user_surface_config_path,
            chat_backend_driver: None,
            chat_events_rx: None,
            platform_subscriptions: Vec::new(),
        };
        if let Some(dir) = view.shell.daemon_state_dir()
            && view.oc.sessions.is_empty()
        {
            let _ = view.hydrate_session_headers_from_path(&dir.join(SESSION_HEADERS_FILENAME));
        }
        view
    }
}

impl Render for SharbhDesktopView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let _ = self.flush_render_parts();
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
        let sash_line = crate::gpui::tokens::chrome_border_ref(theme_id, chrome);
        let center = match self.active_stage_overlay {
            None if self.outliner.active => div()
                .flex()
                .flex_col()
                .min_w_0()
                .min_h_0()
                .flex_1()
                .child(crate::gpui::outliner::render_outliner_stage(self, cx))
                .into_any_element(),
            None if self.shell.layout.mode == WorkspaceMode::ThreadFirst => div()
                .flex()
                .flex_col()
                .min_w_0()
                .min_h_0()
                .flex_1()
                .p_3()
                .child(crate::gpui::thread::render_thread_stage(self, cx))
                .into_any_element(),
            None => {
                use crate::gpui::splits::{
                    ResizeHandle, render_horizontal_sash, render_vertical_sash,
                };
                let stacked = self.terminal_split_axis == srx_kit::PaneSplitAxis::Vertical;
                let ratio = self.split_ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                let entity = cx.entity().downgrade();
                let size_observer = canvas(
                    move |bounds, _, cx| {
                        let w = f32::from(bounds.size.width);
                        let h = f32::from(bounds.size.height);
                        if w > 1.0 && h > 1.0 {
                            let _ = entity.update(cx, |view, _| {
                                view.center_stage_size_px = (w, h);
                            });
                        }
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .inset_0();
                let mut stage = div().relative().flex().min_w_0().min_h_0().flex_1().p_2();
                stage = if stacked {
                    stage.flex_col()
                } else {
                    stage.flex_row()
                };
                stage = stage.child(size_observer);
                let active_split = self.active_resize == Some(ResizeHandle::CenterSplit);
                if !self.terminal_drawer_open {
                    stage.child(crate::gpui::code::render_code_pane(self, cx))
                } else if self.terminal_maximized {
                    stage.child(crate::gpui::pty::render_terminal_pane(self, cx))
                } else if stacked {
                    stage
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_basis(relative(ratio))
                                .flex_shrink_0()
                                .min_w_0()
                                .min_h_0()
                                .pb_1()
                                .child(crate::gpui::code::render_code_pane(self, cx)),
                        )
                        .child(render_horizontal_sash(
                            "sash-center-split",
                            ResizeHandle::CenterSplit,
                            active_split,
                            chrome.accent_primary,
                            sash_line,
                            cx,
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w_0()
                                .min_h_0()
                                .pt_1()
                                .child(crate::gpui::pty::render_terminal_pane(self, cx)),
                        )
                } else {
                    stage
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_basis(relative(ratio))
                                .flex_shrink_0()
                                .min_w_0()
                                .min_h_0()
                                .pr_1()
                                .child(crate::gpui::code::render_code_pane(self, cx)),
                        )
                        .child(render_vertical_sash(
                            "sash-center-split",
                            ResizeHandle::CenterSplit,
                            active_split,
                            chrome.accent_primary,
                            sash_line,
                            cx,
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w_0()
                                .min_h_0()
                                .pl_1()
                                .child(crate::gpui::pty::render_terminal_pane(self, cx)),
                        )
                }
                .into_any_element()
            }
            Some(other) => {
                let secondary = match other {
                    MainStageOverlay::Board => self.render_board_overlay(cx).into_any_element(),
                    MainStageOverlay::Roadmap => self.render_roadmap_overlay(cx).into_any_element(),
                    MainStageOverlay::Proposals => {
                        self.render_proposals_overlay(cx).into_any_element()
                    }
                    MainStageOverlay::Report => self.render_report_overlay(cx).into_any_element(),
                    MainStageOverlay::Eval => self.render_eval_overlay(cx).into_any_element(),
                };
                let dock_label = match other {
                    MainStageOverlay::Proposals | MainStageOverlay::Roadmap => {
                        Some("Dock in Inspector")
                    }
                    MainStageOverlay::Report => Some("Open in Settings Overlay"),
                    _ => None,
                };
                let ctrl_r =
                    crate::gpui::tokens::morph_control_radius_px(self.shell.active_effect_intent());
                let header_left = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("btn-back-to-workbench")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .rounded(gpui::px(ctrl_r))
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_stage_overlay();
                                cx.notify();
                            }))
                            .child(crate::gpui::assets::icon(
                                "chevron-left",
                                12.0,
                                chrome.accent_primary,
                            ))
                            .child("Workbench"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child("/"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(other.label()),
                    );
                let header_right = dock_label.map(|label| {
                    div()
                        .id("btn-dock-secondary-tab")
                        .px_2()
                        .py_1()
                        .rounded(gpui::px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            match other {
                                MainStageOverlay::Proposals | MainStageOverlay::Roadmap => {
                                    this.inspector_open = true;
                                    this.set_drawer_view(
                                        srx_kit::ToolId::Review,
                                        Some(ReviewSubTab::Plan),
                                    );
                                }
                                MainStageOverlay::Report => {
                                    this.open_settings_section(SettingsSection::Report);
                                }
                                _ => {}
                            }
                            this.close_stage_overlay();
                            cx.notify();
                        }))
                        .child(label)
                        .into_any_element()
                });
                crate::gpui::subview::render_subview_shell_with_header(
                    "workbench-subview",
                    rgba8_to_gpui(sash_line),
                    header_left.into_any_element(),
                    header_right,
                    secondary,
                )
                .into_any_element()
            }
        };

        let mut root = div()
            .id("sharbh-desktop-root")
            .debug_selector(|| "sharbh-desktop-root".to_owned())
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgba8_to_gpui(chrome.bg_canvas))
            .text_color(rgba8_to_gpui(chrome.fg_primary))
            .when(
                self.shell.font_profile().effective != DesktopFontProfile::SystemNative,
                |el| el.font_family(SharedString::from(self.shell.font_profile().ui_family)),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseDownEvent, _, _cx| {
                    this.shell.focus_modality = srx_kit::FocusModality::Pointer;
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                let mut dirty = this.update_resize(ev.position);
                if this.shell.layout.mode == WorkspaceMode::ThreadFirst {
                    let pos = match this.tab_strip.orientation {
                        srx_kit::TabStripOrientation::Horizontal => f32::from(ev.position.y),
                        srx_kit::TabStripOrientation::Vertical => f32::from(ev.position.x),
                    };
                    let now_ms = this.monotonic_origin.elapsed().as_millis() as u64;
                    this.sync_tab_strip_guards();
                    if this.edge_hot_zone.update_pointer(
                        pos,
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
                    && !ks.modifiers.shift
                    && !ks.modifiers.alt
                {
                    let lk = ks.key.to_ascii_lowercase();
                    if lk == "c" {
                        if let Some(text) = this.copy_editor_selection() {
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                            cx.notify();
                            return;
                        }
                    } else if lk == "x" {
                        match this.cut_editor_selection() {
                            Ok(Some(text)) => {
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                            }
                            Ok(None) => {}
                            Err(err) => this.apply_action_status(Err(err)),
                        }
                        cx.notify();
                        return;
                    } else if lk == "v" {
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
                            cx.notify();
                            return;
                        }
                    } else if lk == "v"
                        && let Some(raw) = cx.read_from_clipboard().and_then(|c| c.text())
                    {
                        let res = this.paste_into_terminal(&raw);
                        this.apply_action_status(res);
                        cx.notify();
                        return;
                    }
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
            .child(center);
        let _ = self.drain_chat_stream_into_timeline();
        let vertical_autohide_overlay = self.shell.layout.mode == WorkspaceMode::ThreadFirst
            && self.tab_strip.orientation == srx_kit::TabStripOrientation::Vertical
            && self.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide
            && self.tab_strip.revealed
            && !self.shell.is_kiosk_tv();
        let show_left_rail = if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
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
        let mut middle = div()
            .relative()
            .flex()
            .flex_row()
            .flex_1()
            .min_h_0()
            .min_w_0();
        if show_left_rail {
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
        if self.inspector_open && !clamped_docks.inspector_collapsed {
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
        if vertical_autohide_overlay {
            let chrome_layout = srx_kit::ChromeLayoutSolver::solve(srx_kit::ChromeLayoutInput {
                viewport_width_px: viewport_w_f32,
                rail_width_px: self.rail_width_px,
                fixed_right_chrome_px: srx_kit::APPROVAL_BEACON_SLOT_PX + 420.0,
                dynamic_type_scale: self.dynamic_type_scale.clamp(1.0, 2.0),
                is_macos: cfg!(target_os = "macos"),
                is_fullscreen: window.is_fullscreen(),
                main_stage_is_split: self.inspector_open,
                tab_count: self.oc.sessions.len(),
                orientation: self.tab_strip.orientation,
                visibility: self.tab_strip.visibility,
            });
            if chrome_layout.use_slide_over {
                let use_scrim = !theme_id.is_high_contrast()
                    && theme_id != srx_icons::community::ThemeRef::Builtin(ThemeId::ShunyaDark);
                middle = middle.child(
                    div()
                        .id("workbench-autohide-backdrop")
                        .debug_selector(|| "workbench-autohide-backdrop".to_owned())
                        .absolute()
                        .inset_0()
                        .when(use_scrim, |el| {
                            el.bg(gpui::Rgba {
                                r: 0.0,
                                g: 0.0,
                                b: 0.0,
                                a: 0.28,
                            })
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.tab_strip.dismiss_reveal();
                            cx.notify();
                        })),
                );
            }
            let overlay_rail_px = if clamped_docks.rail_px > 0 {
                clamped_docks.rail_px as f32
            } else {
                self.rail_width_px
                    .max(srx_kit::DESKTOP_DEFAULT_RAIL_WIDTH_PX as f32)
            };
            middle = middle.child(
                div()
                    .id("workbench-autohide-rail-overlay")
                    .debug_selector(|| "workbench-autohide-rail-overlay".to_owned())
                    .absolute()
                    .top_0()
                    .bottom_0()
                    .left_0()
                    .bg(crate::gpui::tokens::rgba8(chrome.bg_elevated))
                    .border_r_1()
                    .border_color(crate::gpui::tokens::rgba8(sash_line))
                    .child(crate::gpui::rail::render_rail(self, overlay_rail_px, cx)),
            );
        }
        let horizontal_autohide_overlay = self.shell.layout.mode == WorkspaceMode::ThreadFirst
            && self.tab_strip.orientation == srx_kit::TabStripOrientation::Horizontal
            && self.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide
            && self.tab_strip.revealed
            && !self.shell.is_kiosk_tv();
        if horizontal_autohide_overlay {
            let (h_tabs, h_active_idx) = crate::gpui::tabs::build_top_bar_tabs(&self.oc);
            let use_scrim = !theme_id.is_high_contrast()
                && theme_id != srx_icons::community::ThemeRef::Builtin(ThemeId::ShunyaDark);
            middle = middle.child(
                div()
                    .id("workbench-autohide-h-backdrop")
                    .debug_selector(|| "workbench-autohide-h-backdrop".to_owned())
                    .absolute()
                    .inset_0()
                    .when(use_scrim, |el| {
                        el.bg(gpui::Rgba {
                            r: 0.0,
                            g: 0.0,
                            b: 0.0,
                            a: 0.18,
                        })
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.tab_strip.dismiss_reveal();
                        cx.notify();
                    })),
            );
            let mut strip = div()
                .id("workbench-autohide-horizontal-overlay")
                .debug_selector(|| "workbench-autohide-horizontal-overlay".to_owned())
                .absolute()
                .top_0()
                .left_0()
                .right_0()
                .px_3()
                .py_2()
                .bg(crate::gpui::tokens::rgba8(chrome.bg_elevated))
                .border_b_1()
                .border_color(crate::gpui::tokens::rgba8(sash_line))
                .shadow_lg()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1p5();
            for (idx, (sid, label)) in h_tabs.into_iter().enumerate() {
                let is_active = idx == h_active_idx;
                let click_sid = sid.clone();
                strip = strip.child(
                    div()
                        .id(SharedString::from(format!("wb-autohide-h-tab-{idx}")))
                        .debug_selector(move || format!("wb-autohide-h-tab-{idx}"))
                        .px_2()
                        .py_1()
                        .rounded(px(6.0))
                        .when(is_active, |el| {
                            el.bg(crate::gpui::tokens::rgba8(chrome.bg_selection))
                        })
                        .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(crate::gpui::tokens::rgba8(if is_active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if !click_sid.is_empty() {
                                this.oc_switch_session(click_sid.clone());
                            }
                            let _ = this.tab_strip.dismiss_reveal();
                            cx.notify();
                        }))
                        .child(SharedString::from(label)),
                );
            }
            strip = strip.child(
                div()
                    .id("wb-autohide-h-new")
                    .debug_selector(|| "wb-autohide-h-new".to_owned())
                    .px_2()
                    .py_1()
                    .rounded(px(6.0))
                    .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(crate::gpui::tokens::rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.oc_create_session();
                        let _ = this.tab_strip.dismiss_reveal();
                        cx.notify();
                    }))
                    .child("+"),
            );
            middle = middle.child(strip);
        }
        if self.approval_beacon_popover_open
            && !self.approval_capsule_open
            && !self.shell.is_kiosk_tv()
        {
            let live = self.shell.live_state();
            let pending = live
                .pending_approval_count
                .saturating_add(live.open_gate_count);
            let jump_sid = self
                .oc
                .active_session_id
                .clone()
                .or_else(|| self.oc.sessions.first().map(|s| s.session_id.clone()));
            let mut pop = div()
                .id("workbench-approval-popover")
                .debug_selector(|| "workbench-approval-popover".to_owned())
                .absolute()
                .top_2()
                .right_3()
                .min_w(px(260.0))
                .max_w(px(360.0))
                .p_3()
                .rounded(px(10.0))
                .bg(crate::gpui::tokens::rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(crate::gpui::tokens::rgba8(chrome.border_default))
                .shadow_lg()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(crate::gpui::assets::icon(
                            "shield",
                            13.0,
                            chrome.status_warn,
                        ))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(crate::gpui::tokens::rgba8(chrome.fg_primary))
                                .child(format!("{pending} pending approval(s)")),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(crate::gpui::tokens::rgba8(chrome.fg_muted))
                        .child(format!(
                            "{} approval(s) · {} gate(s)",
                            live.pending_approval_count, live.open_gate_count
                        )),
                );
            let mut actions = div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1p5()
                .pt_0p5();
            if let Some(sid) = jump_sid {
                actions = actions.child(
                    div()
                        .id("wb-approval-jump-session")
                        .debug_selector(|| "wb-approval-jump-session".to_owned())
                        .px_2p5()
                        .py_1()
                        .rounded(px(6.0))
                        .bg(crate::gpui::tokens::rgba8(chrome.bg_recessed))
                        .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(crate::gpui::tokens::rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.oc_switch_session(sid.clone());
                            this.approval_beacon_popover_open = false;
                            cx.notify();
                        }))
                        .child("Jump to Session"),
                );
            }
            actions = actions
                .child(
                    div()
                        .id("wb-approval-open-capsule")
                        .debug_selector(|| "wb-approval-open-capsule".to_owned())
                        .px_2p5()
                        .py_1()
                        .rounded(px(6.0))
                        .bg(crate::gpui::tokens::rgba8(chrome.status_warn))
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(crate::gpui::tokens::rgba8(chrome.bg_canvas))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.approval_beacon_popover_open = false;
                            this.open_approval_capsule();
                            cx.notify();
                        }))
                        .child("SafetyCapsule (Alt+A)"),
                )
                .child(
                    div()
                        .id("wb-approval-popover-close")
                        .debug_selector(|| "wb-approval-popover-close".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(6.0))
                        .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(crate::gpui::tokens::rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.approval_beacon_popover_open = false;
                            cx.notify();
                        }))
                        .child("Close"),
                );
            pop = pop.child(actions);
            middle = middle.child(pop);
        }
        if self.tab_overflow_open
            && self.shell.layout.mode == WorkspaceMode::ThreadFirst
            && !self.shell.is_kiosk_tv()
        {
            let (overflow_tabs, overflow_active_idx) =
                crate::gpui::tabs::build_top_bar_tabs(&self.oc);
            let mut menu = div()
                .id("workbench-tab-overflow-menu")
                .debug_selector(|| "workbench-tab-overflow-menu".to_owned())
                .absolute()
                .top_1()
                .left_3()
                .min_w(px(180.0))
                .max_w(px(280.0))
                .p_1()
                .rounded(px(8.0))
                .bg(crate::gpui::tokens::rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(crate::gpui::tokens::rgba8(sash_line))
                .flex()
                .flex_col()
                .gap_0p5();
            for (idx, (sid, label)) in overflow_tabs.into_iter().enumerate() {
                let is_active = idx == overflow_active_idx;
                let click_sid = sid.clone();
                menu = menu.child(
                    div()
                        .id(SharedString::from(format!("wb-overflow-tab-{idx}")))
                        .debug_selector(move || format!("wb-overflow-tab-{idx}"))
                        .px_2()
                        .py_1()
                        .rounded(px(6.0))
                        .when(is_active, |el| {
                            el.bg(crate::gpui::tokens::rgba8(chrome.bg_selection))
                        })
                        .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(crate::gpui::tokens::rgba8(if is_active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if !click_sid.is_empty() {
                                this.oc_switch_session(click_sid.clone());
                            }
                            this.tab_overflow_open = false;
                            cx.notify();
                        }))
                        .child(SharedString::from(label)),
                );
            }
            middle = middle.child(menu);
        }

        self.sync_tab_strip_guards();
        let chrome_policy = self.resolved_chrome_policy();
        let raw_lock_active =
            (chrome_policy.pin_reasons & srx_kit::Zone0PinReason::PtyRawLockActive.bit()) != 0;
        let show_top_chrome = !self.distraction_free;
        if show_top_chrome {
            if chrome_policy.mask.hide_top_bar
                && self.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide
                && !self.tab_strip.revealed
                && !self.approval_beacon_popover_open
            {
                root = root.child(crate::gpui::chrome::render_canvas_drag_strip(
                    self,
                    window.is_fullscreen(),
                    viewport_w_f32,
                    &chrome_policy,
                    cx,
                ));
            } else if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
                let (tabs, active_idx) = crate::gpui::tabs::build_top_bar_tabs(&self.oc);
                root = root.child(crate::gpui::tabs::render_integrated_top_bar(
                    self,
                    viewport_w_f32,
                    window.is_fullscreen(),
                    self.tab_strip.orientation,
                    &tabs,
                    active_idx,
                    cx,
                ));
            } else {
                root = root.child(crate::gpui::chrome::render_titlebar(
                    self,
                    window.is_fullscreen(),
                    viewport_w_f32,
                    cx,
                ));
            }
        }
        root = root.child(middle);
        if !self.distraction_free {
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
            } else if self.should_show_canvas_turn0_hint(&chrome_policy, raw_lock_active) {
                root = root.child(
                    div()
                        .absolute()
                        .bottom(px(8.0))
                        .right(px(12.0))
                        .child(crate::gpui::chrome::render_canvas_turn0_hint_chip(self, cx)),
                );
            }
        }

        for el in self.ime_and_overlay_elements(viewport_w_u32, viewport_h_u32, cx) {
            root = root.child(el);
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
