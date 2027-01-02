#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust Ratatui terminal surface for Sharbh (`srx-tui`).

pub mod antigravity;
pub mod app;
pub mod daemon;
pub mod editor;
pub mod opencode;
pub mod outliner;
pub mod render;
pub mod report;
pub mod repro;
pub mod review;
pub mod runtime;
pub mod theme;
pub mod widgets;
pub mod widgets_batch10;
pub mod widgets_batch11;
pub mod widgets_batch12;
pub mod widgets_batch3;
pub mod widgets_batch4;
pub mod widgets_batch5;
pub mod widgets_batch6;
pub mod widgets_batch7;
pub mod widgets_batch8;
pub mod widgets_batch9;
pub mod widgets_shadcn_composites;
pub mod widgets_shadcn_controls;
pub mod workspace;
pub mod zed;

pub use opencode::{
    BtwOverlay, MultilineComposer, PickerItem, PickerKind, PickerModal, QuestionDialog,
    ScrollableDiffState,
};
pub use outliner::{TUI_OUTLINER_SIDEBAR_MIN_COLS, TuiOutlinerState};

pub use antigravity::{
    DiscoveredSkill, MAX_DISCOVERED_SKILLS, MentionCandidate, SLASH_COMMAND_CATALOG,
    SlashCommandSpec, SlashForward, classify_slash_forward, discover_workspace_skills,
    is_valid_skill_slug, mention_completions, slash_completions, slash_completions_with_skills,
};
pub use app::{
    ApprovalDecisionOption, ApprovalModal, CANVAS_TURN0_HINT_TEXT, ComposerCycleMode,
    ComposerState, ContextAuditOverlay, ContextSegment, ContextSegmentKind,
    DEFAULT_UNDO_TOAST_TTL_MS, DiffReviewController, DiffScopeMode, IdeOverlayTab, LayoutMode,
    LeaderGroup, LeaderHud, McpAppManifest, NerdFontGlyphAudit, PlanViewMode, ResourceMetricKind,
    ResourceSparkline, RoamOverlayTab, SlashCommandResult, SubmitAction, TuiApp, TuiDiffReview,
    TuiDiffSection, TuiError, TuiOverlay, TuiPane, TuiRoamState, UndoToast, WorkerDiagState,
    composer_newline_hint, density_clamp_notice, effective_density_for_tui_layout,
    sanitize_terminal_text, verify_nerd_font_glyph_palette,
};
pub use daemon::{DaemonBridge, ProximityPairView};
pub use editor::{
    DEFAULT_ESC_TIMEOUT_MS, TUI_MAX_EDITABLE_BYTES, TUI_SPLIT_MIN_COLS, TuiEditorState,
};
pub use render::{
    density_padding, render_app, render_plugin_approval_lines, render_plugin_slot_lines,
    render_protocol_summary_lines, render_ptc_trace_lines, smoke_render_app_summary,
    smoke_render_mini_summary, smoke_render_summary,
};
pub use report::{ReportComposerModal, ReportField};
pub use review::{
    REVIEW_DISPOSITION_OPTIONS, ReviewKeyAction, TuiReviewRouteState, decide_review,
    dispatch_review_key, fetch_review_proof, fetch_review_queue_status, fetch_review_units,
    freeze_autoclear, refresh_review_state, walkthrough_step_count,
};
pub use runtime::{
    MAX_COMPOSER_BUF_BYTES, TuiAppMode, TuiLoopAction, TuiRunOptions, apply_kkp_attach,
    dispatch_blobs_command, dispatch_submitted_line, handle_key_event, handle_paste_event,
    read_masked_secret_line, resolve_esc_timeout, run_interactive, write_user_surface_density,
    write_user_surface_profile,
};
pub use theme::{
    BUILTIN_JSON_THEME_COUNT, MAX_THEME_JSON_BYTES, MIN_THEME_CONTRAST_RATIO, ThemeSchemaColors,
    ThemeSchemaDocument, all_builtin_json_themes, ansi_to_ratatui, builtin_json_theme,
    builtin_json_theme_slugs, validate_theme_json, wcag_contrast_ratio,
};
pub use workspace::{
    DEFAULT_TUI_VIEW_LINES, MAX_TUI_FILE_BYTES, MAX_TUI_SEARCH_MATCHES, TuiFileExcerpt,
    TuiSearchHit, is_sensitive_path, read_tui_file_window, search_tui_workspace,
};
pub use zed::{
    MAX_TUI_DELTA_COMMENTS, MAX_TUI_DELTA_OPS, MAX_TUI_DELTA_WORKTREES, TuiDeltaComment,
    TuiDeltaOp, TuiDeltaWorktree, TuiZedDeltaState,
};
