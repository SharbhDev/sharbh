#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Desktop and TV kiosk `StranglerSeam` shell for Sharbh (`ADR-0001`, `specs/surfaces.md`).

pub mod antigravity;
pub mod backend;
pub mod daemon;
pub mod fonts;
#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
pub mod gpui;
#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
pub mod gpui_app;
pub mod icons;
pub mod ide;
pub mod media;
pub mod opencode_desk;
pub mod security;
pub mod shell;
pub mod shm;
pub mod state;
pub mod subsystems;
pub mod syntax;
pub mod terminal;
pub mod workspace;
pub mod zed_ai;
pub mod zed_collab;
pub mod zed_delta;
pub mod zed_runtime;

pub use antigravity::AntigravityDeskState;
pub use backend::{
    ACTIVE_TICK_HZ, GPU_RESET_TRIP_COUNT, GPU_RESET_WINDOW_SECS, GpuBackend, GpuCircuitBreaker,
    GpuiSurfaceBackend, HEADLESS_FRAME_HEIGHT, HEADLESS_FRAME_WIDTH, HeadlessDesktopBackend,
    RgbaFrame, SurfaceBackend, TV_KIOSK_TICK_HZ, host_snapshot_from_sys, select_default_backend,
    software_fallback_for,
};
pub use daemon::{
    DaemonSnapshot, DaemonWorker, DaemonWorkerMetrics, DesktopDaemonClient, DesktopLiveAction,
    DesktopLiveResult, DesktopLiveState, IpcLane, MAX_IPC_LANE0_DEPTH, MAX_IPC_LANE1_DEPTH,
    MAX_IPC_LANE2_DEPTH, NON_REVERSIBLE_DWELL_MS, UiDaemonBridge, UiPressureSubscriber,
    WorkerRequestMeta, WorkerResponseEnvelope, WorkerWakeupFn, check_approval_dwell,
    desktop_plugin_approval_plan, format_approval_binding, is_non_reversible_approval,
    main_thread_ipc_calls_total, register_ui_main_thread, set_strict_main_thread_ipc_guard,
};
pub use fonts::{
    DesktopFontProfile, FontFallbackReason, MAX_SIDECAR_FONT_BYTES, ResolvedFontProfile,
    SHARBH_GO_EXPECTED_FILES, SHARBH_NF_EXPECTED_FILES, VerifiedSidecarFont, audit_ttf_cleanroom,
    default_sidecar_font_dirs, load_verified_sidecar_font_bytes, read_user_global_font_profile,
    read_user_global_font_profile_from_text, resolve_desktop_font_profile,
};
pub use icons::{IconCacheKey, IconPathCache, MAX_CACHED_ICONS};
pub use ide::{
    DiffViewLayout, FileTimelineModel, IdeAction, IdeBufferSession, IdeWorkbenchController,
    LspHierarchyNode, LspOverlayCodeAction, LspOverlayCompletion, LspOverlayDiagnostic,
    LspOverlayInlayHint, LspOverlayState, LspOverlaySymbol, LspRenamePreviewEntry, LspSemanticSpan,
    MAX_LSP_OVERLAY_ITEMS, MAX_SCM_GRAPH_COMMITS, MAX_TIMELINE_ENTRIES, MultiDiffToggle,
    QuickDiffGutter, QuickDiffMark, ScmGraphCommit, ScmGraphModel, TimelineEntry, TimelineSource,
};
pub use media::{
    DecodedRasterImage, MAX_MEDIA_CHUNK_BYTES, MAX_MEDIA_FILE_BYTES, MAX_RASTER_CACHE_BYTES,
    MAX_RASTER_DECODED_BYTES, MAX_RASTER_DECODED_DIM, MAX_RASTER_INPUT_BYTES, MediaByteRange,
    MediaCapabilityToken, MediaRangeResponse, MediaStreamError, MediaStreamRegistry,
    RasterLruCache, decode_local_raster_bounded, parse_range_header, sanitize_svg_strict,
};
pub use opencode_desk::{
    CANONICAL_PROVIDERS, CachedReviewSummary, CachedSessionSnapshot, DiffViewMode,
    OPEN_CODE_SLASH_COMMANDS, OpenCodeDeskState, OpenCodeSettingsPage, OpenCodeSettingsState,
    PermissionRuleSummary, ReasoningEffort, SESSION_DETAIL_LRU_CAPACITY,
};
pub use security::{
    DEEP_LINK_MIN_DWELL_MS, DeepLinkAction, DeepLinkGuard, DropPasteGuard, DropPastePayload,
    MAX_DEEP_LINK_BYTES, MAX_IMAGE_BYTES, MAX_IMAGE_DIM, MAX_MARKDOWN_PREVIEW_BYTES, Osc8LinkGuard,
    Osc8LinkKind, Osc8LinkResult, PreviewRenderOutput, PreviewRenderer, PreviewUrlGuard,
    validate_outliner_asset_bytes,
};
pub use shell::{
    DesktopShell, FirstFrameBootState, IDLE_PSS_EVICT_THRESHOLD_KIB, SmokeSummary, parse_theme_slug,
};
pub use shm::{
    MAX_SEQLOCK_RETRIES, MAX_VIEWPORT_COLS, MAX_VIEWPORT_ROWS, PACKED_CELL_LEN, ShmViewportReader,
    VIEWPORT_HEADER_LEN, VIEWPORT_MAGIC, VIEWPORT_VERSION, ViewportSnapshot, encode_viewport_frame,
};
pub use srx_kit::{
    A11yLatencyBudget, A11yLatencyReport, FocusRegionRing, LiveRegionAnnouncement,
    LiveRegionPoliteness, PartFlushReport, PartRegion, PartViewHost, PlanProposalReviewModel,
    RenderBudget, RovingTabIndex, SlashDispatchEnvelope, ThrottledA11yAdapter,
};
pub use state::{
    DEFAULT_INSPECTOR_WIDTH_PX, DEFAULT_RAIL_WIDTH_PX, DEFAULT_SPLIT_RATIO,
    DEFAULT_TERMINAL_HEIGHT_PX, MAX_INSPECTOR_WIDTH_PX, MAX_QUOTA_PANEL_BYTES, MAX_RAIL_WIDTH_PX,
    MAX_SESSION_HEADERS_BYTES, MAX_SESSION_HEADERS_COUNT, MAX_SPLIT_RATIO, MAX_TERMINAL_HEIGHT_PX,
    MAX_WORKBENCH_LAYOUT_BYTES, MAX_WORKBENCH_LAYOUT_V2_BYTES, MIN_CENTER_STAGE_WIDTH_PX,
    MIN_INSPECTOR_WIDTH_PX, MIN_RAIL_WIDTH_PX, MIN_SPLIT_RATIO, MIN_TERMINAL_HEIGHT_PX,
    QUOTA_PANEL_FILENAME, QUOTA_PANEL_SCHEMA_VER, QuotaPanelStateV1, SASH_WIDTH_PX,
    SESSION_HEADERS_FILENAME, SESSION_HEADERS_SCHEMA_VER, SessionHeaderEntryV1, SessionHeadersV1,
    SrxCapWriteReport, UiStateLoadOutcome, WORKBENCH_LAYOUT_FILENAME, WORKBENCH_LAYOUT_SCHEMA_VER,
    WORKBENCH_LAYOUT_V2_FILENAME, WORKBENCH_LAYOUT_V2_SCHEMA_VER, WorkbenchLayoutLoadOutcome,
    WorkbenchLayoutV1, WorkbenchLayoutV2, WorkbenchLayoutV2LoadOutcome, coordinate_side_widths,
    flush_srxcap_to_dir, load_or_default_quota_panel_file, load_or_default_session_headers_file,
    load_or_migrate_workbench_layout_v2, load_or_rotate_ui_state_file,
    load_or_rotate_workbench_layout_file, save_quota_panel_file, save_session_headers_file,
    save_ui_state_file, save_workbench_layout_file, save_workbench_layout_v2,
};
pub use subsystems::{
    BreakpointKind, DebugPanelState, DebugSessionStatus, DebugStackFrame, DebugVariableEntry,
    DisasmLine, IdeSubsystemsState, InlineDebugValue, MAX_BREAKPOINTS, MAX_MARKETPLACE_ROWS,
    MAX_OUTPUT_PANEL_LINE_BYTES, MAX_OUTPUT_PANEL_LINES, MAX_PDF_ZOOM_PCT, MAX_PLUGINS_LISTED,
    MAX_SUBSYSTEM_DEBUG_CONSOLE_LINES, MAX_UI_PROCESSES, MAX_UI_TASKS, MAX_WATCH_EXPRESSIONS,
    MIN_PDF_ZOOM_PCT, MarkdownScrollSyncState, MarketplaceCatalogEntry, MarketplacePanelState,
    MediaCarouselItem, MediaCarouselState, NotebookOutlineEntry, NotebookPanel,
    NotebookVariableEntry, OutputLogLevel, OutputPanelLine, OutputPanelState, PluginListEntry,
    PluginsPanelState, PreviewSurfaceMode, ProcessExplorerPanelState, SimpleBrowserState,
    SubsystemAction, TasksPanelState, TestExplorerPanel, TestPeekFailure, UiBreakpoint,
    UiProcessEntry, UiTaskEntry, VisualPdfViewerState, WebviewIpcEnvelope, WebviewPanelBridge,
    WorkspaceTrustUiState,
};
pub use syntax::{MAX_SYNTAX_LINE_BYTES, SyntaxRole, tokenize_line};
pub use terminal::{
    CellStyle, DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS, MAX_CSI_PARAM_BYTES, MAX_OSC_TITLE_BYTES,
    MAX_TERM_COLS, MAX_TERM_ROWS, MAX_TERM_SCROLLBACK_LINES, MIN_TERM_COLS, MIN_TERM_ROWS,
    TerminalColor, TerminalRenderRow, TerminalScreen, TerminalSpan, encode_keystroke,
    encode_keystroke_with_alt, format_pty_paste,
};
pub use workspace::{
    DEFAULT_EDITOR_PAGE_LINES, EAGER_DERIVED_MAX_LINES, EditorDocument, FilePreviewKind,
    MAX_EDITOR_FILE_BYTES, MAX_PREVIEW_FILE_BYTES, MAX_SCAN_DEPTH, MAX_WORKSPACE_FILES,
    WorkspaceExplorer, WorkspaceFileEntry, WorkspacePreviewPayload, WorkspaceWorkbenchState,
    classify_extension, is_protected_write_path, is_protected_write_path_for_human,
    is_sensitive_search_path, preview_confined, resolve_confined_path,
};
pub use zed_ai::{
    AgentPanelController, AgentPanelMessage, AgentProfileKind, ContextMention,
    EditPredictionController, EditPredictionMode, EditPredictionProposal,
    InlineAssistantController, InlineAssistantDraft, MAX_AGENT_TRANSCRIPT_MESSAGES,
    MAX_PREDICTION_HISTORY,
};
pub use zed_collab::{CollabWorkbenchModel, UiCollabChannel, UiPeerPresence};
pub use zed_delta::{
    MAX_UI_ANCHORED_COMMENTS, MAX_UI_DELTA_OPS, MAX_UI_VIRTUAL_WORKTREES, UiAnchoredComment,
    UiDeltaAuthor, UiDeltaOp, UiVirtualWorktree, UiZedTaskRecord, ZedDeltaWorkbench,
};
pub use zed_runtime::{
    DapBreakpoint, DapBreakpointKind, DapStackFrame, DapStepAction, DapVariable, DapWorkbenchModel,
    ExtensionWorkbenchModel, MAX_DEBUG_CONSOLE_LINES, MAX_REPL_OUTPUT_BYTES, RemoteSessionEntry,
    RemoteTargetKind, RemoteWorkbenchModel, ReplCell, ReplTrustState, ReplWorkbenchModel,
    WasiExtensionEntry, WatchEntry, sanitize_runtime_output,
};
