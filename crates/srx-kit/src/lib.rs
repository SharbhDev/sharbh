#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Headless `wasm32`-clean UI models, layout, TV grid, plan DAG, MCP host, and `.srxcap`.

pub mod airgap;
pub mod blobs;
pub mod breakpoints;
pub mod density;
pub mod eval;
pub mod fonts;
#[cfg(not(target_arch = "wasm32"))]
pub mod hotexit;
pub mod i18n;
pub mod identity;
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub mod logseq;
pub mod mcp_host;
pub mod mesh;
pub mod morph;
pub mod outliner;
#[cfg(feature = "editor")]
pub mod overlay;
#[cfg(feature = "editor")]
pub mod palette;
#[cfg(feature = "editor")]
pub mod part;
pub mod plan;
pub mod ptc_trace;
pub mod ref_uri;
mod secret_compat;
pub mod shell;
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub mod sublime;
pub mod term_import;
pub mod text;
pub mod tv;
pub mod types;
#[cfg(feature = "editor")]
pub mod vscode_import;
pub mod whiteboard;
pub mod widgets;
#[cfg(feature = "editor")]
pub mod workbench;
pub mod workspace_layout;
#[cfg(feature = "editor")]
pub mod zed_config;

pub use airgap::{
    AIRGAP_BADGE_LOCAL, AirgapExportReceiptView, AirgapSurfaceView, PROXIMITY_BADGE_ACTIVE,
    PROXIMITY_CONTROLLER_POWER_DISCLOSURE, PROXIMITY_HOSTNAME_EXPOSURE_WARNING,
    PROXIMITY_OVERSIZE_FALLBACK_HINT, ProximityPairingSheetView, ProximitySurfaceView,
    sanitize_lane_b_display,
};
pub use blobs::{
    BlobExplainView, BlobSurfaceView, BlobTransferRow, BlobUiIntent, MAX_BLOB_LABEL_BYTES,
    MAX_BLOB_REASON_BYTES, MAX_BLOB_SURFACE_ENTRIES, sanitize_blob_display,
};
pub use breakpoints::{BreakpointClass, LayoutMetrics, LayoutPane, LayoutTree};
pub use density::{
    AppearanceResolvedEvent, DENSITY_UNIT_PX, DensityClampReason, DensityMetrics,
    DensityResolution, DensitySource, DensityTransitionRecord, MAX_DENSITY_TRANSITION_RECORDS,
    MinimalShellState, ShellDrawerIntent, TuiDensitySpacing, UiDensity,
    canonical_density_vectors_yaml, density_metrics, effective_touch_target_android_dp,
    effective_touch_target_pt, effective_tui_density, effective_tui_density_for_layout,
    resolve_effective_density,
};
pub use eval::{
    EvalCaseSummary, EvalGateStatus, EvalGateView, MAX_EVAL_CASES, MAX_EVAL_LABEL_BYTES,
};
pub use fonts::{
    DesktopFontProfile, FontFallbackReason, MAX_SIDECAR_FONT_BYTES, ResolvedFontProfile,
    SHARBH_GO_EXPECTED_FILES, SHARBH_NF_EXPECTED_FILES, VerifiedSidecarFont, audit_ttf_cleanroom,
    default_sidecar_font_dirs, load_verified_sidecar_font_bytes, parse_manifest_hashes,
    read_user_global_font_profile, read_user_global_font_profile_from_text,
    resolve_desktop_font_profile, sha256_hex, user_font_install_dir,
};
#[cfg(not(target_arch = "wasm32"))]
pub use hotexit::{
    HOT_EXIT_MAX_BUFFER_COMPACT_BYTES, HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES,
    HOT_EXIT_MAX_QUARANTINE_FILES, HOT_EXIT_MAX_TOTAL_BYTES, HOT_EXIT_SCHEMA_VERSION,
    HotExitDeltaEntry, HotExitError, HotExitManifest, decode_manifest, encode_manifest_checked,
    profile_hash_8hex, read_manifest_or_quarantine, write_manifest_atomic,
};
pub use i18n::{
    I18nCatalog, LocaleTag, MAX_FORMATTED_I18N_BYTES, MAX_LOCALE_PACKS, MAX_LOCALE_TAG_BYTES,
    MAX_PACK_BYTES, MAX_PACK_ENTRIES, TranslationPack,
};
pub use identity::{
    IdentityDetailView, IdentityDeviceItemView, IdentityFederationItemView,
    IdentityProfileItemView, IdentityStatusView, IdentityVaultEpochView,
    MAX_IDENTITY_DETAIL_DEVICES, MAX_IDENTITY_DETAIL_FEDERATION, MAX_IDENTITY_DETAIL_PROFILES,
    MAX_IDENTITY_DETAIL_VAULTS,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub use logseq::{
    LogseqImportError, LogseqImportOutcome, MAX_LOGSEQ_EDN_DEPTH, MAX_LOGSEQ_ENTRIES,
    MAX_LOGSEQ_IMPORT_BYTES, import_logseq_config_edn, import_logseq_vault_dir,
};
pub use mcp_host::{
    DefaultMcpAppHost, MAX_ACTIVE_WIDGET_MOUNTS, MAX_SHELL_PERF_RECORDS, MAX_SRXCAP_DIR_BYTES,
    MAX_SRXCAP_RING_BYTES, MAX_WIDGET_FRAME_BYTES, MAX_WIDGET_MSGS_PER_SEC, McpAppCapability,
    McpAppHost, McpAppManifest, McpAppUri, PluginApprovalBuckets, PluginApprovalPrompt,
    PluginApprovalSurfacePlan, ShellBootTelemetry, ShellPerfMetric, ShellPerfRecord, SrxCapRing,
    TuiFallbackNode, UiTelemetryEvent, UiTelemetrySink, plan_plugin_approval_for_surface,
    render_ui_slot_tree_html, render_ui_slot_tree_plain, tui_fallback_to_ui_slot_tree,
    validate_ui_slot_tree,
};
pub use mesh::{MeshBannerState, MeshPeerBadge, MeshUiIntent};
pub use morph::{
    BACKDROP_VIBRANCY_MAX_HZ, BACKOFF_WINDOW_MS, BASE_COOLDOWN_MS, BackdropMode, Bps,
    CRITICAL_AVAILABLE_RAM_BYTES, CRITICAL_PSI_BPS, ClampReason, DEFAULT_REFRESH_MHZ,
    DisplayColorSpace, EFFECT_MIX_FULL_BPS, ELEVATED_AVAILABLE_RAM_BYTES, ELEVATED_PSI_BPS,
    EWMA_WEIGHT_BPS, EffectIntent, EffectiveBackdropPresentation, ExternalPressureEvent,
    FidelityAdapterKind, FidelityBackdropMode, FidelityClampMask, FidelityControlState,
    FidelityEffectIntent, FidelityHostSnapshot, FidelityMode, FidelityPolicyKernel,
    FidelityPowerSource, FidelityPressureEvent, FidelityProbeHealth, FidelityProbeHealthMap,
    FidelityProfile, FidelityRemoteKind, FidelityShaderPass, FidelityStartupVerdict,
    FidelityThermalLevel, FidelityTransitionRecord, GpuAdapterKind, HISTOGRAM_BINS,
    HostCapabilitySnapshot, HostPolicyCeiling, LatchedBackdropCap, MAX_MORPH_TRANSITION_RECORDS,
    MAX_MOTION_HORIZON_MS, MIN_MODAL_BLUR_APCA_LC, MorphDiagnosticsSnapshot, MorphPolicyEngine,
    MorphSliderState, MorphTransitionRecord, NON_CRITICAL_RATE_LIMIT_MS, OffscreenTargetBudget,
    PowerSource, ProbeHealth, ProbeHealthMap, RefreshRate, RemoteKind, SOFT_FADE_MS,
    STABILITY_STEP_UP_MS, SUSTAINED_MISS_MS, ShaderFaultBreaker, ShaderPassId,
    SurfaceFidelityBounds, SurfaceProfilePref, THEME_COUNT, THEME_SCRIM_MIN_BPS, ThermalLevel,
    TierCapabilities, TierRange, TumblingHistogram, UserSurfaceConfig, VrrTearingMode, WINDOW_MS,
    YieldSignal, evaluate_phase_b_shader_pass, format_golden_vectors_yaml, latch_backdrop_cap,
    read_user_global_surface_config_from_text, resolve_backdrop_vibrancy, resolve_vrr_tearing_mode,
    target_budget_us, theme_scrim_min_bps, tier_capabilities, update_surface_config_toml,
};
#[cfg(not(target_arch = "wasm32"))]
pub use morph::{
    read_user_global_surface_config, user_global_surface_config_path,
    write_user_global_surface_config, write_user_surface_config,
};
pub use outliner::{
    BlockStackRef, BlockStackState, MAX_BLOCK_STACK_REFS, NeighborTreeEdge, NeighborTreeModel,
    NeighborTreeNode, OutlinerFrameAction, OutlinerFrameRequest, OutlinerFrameResponse,
    SrsDeckSummary, render_force_graph_svg,
};
#[cfg(feature = "editor")]
#[allow(deprecated)]
pub use overlay::DensityProfile;
#[cfg(feature = "editor")]
pub use overlay::{
    A11Y_MAX_INTERACTIVE_FLUSH_US, A11Y_MAX_INTERVAL_MS, A11Y_MAX_STREAM_HZ, A11Y_MIN_INTERVAL_MS,
    A11Y_MIN_STREAM_HZ, A11yAdapter, A11yLatencyBudget, A11yLatencyReport, A11ySemanticBlock,
    APPROVAL_ESC_MICRO_HINT, AdaptiveFramePacer, ContextKeyExpr, DefaultRenderGuard, IntentEffect,
    KeybindingResolver, KeybindingRule, KeymapPreset, LiveRegionAnnouncement, LiveRegionPoliteness,
    MAX_LIVE_ANNOUNCEMENTS, MAX_LIVE_REGION_BYTES, MAX_LIVE_REGION_RAW_BYTES,
    MAX_OVERLAY_STACK_DEPTH, MAX_PENDING_A11Y_BLOCKS, OverlayDispatcher, OverlayKind, PacingTier,
    PendingChord, RenderBudget, RenderGuard, SafetyCapsuleLock, TabArbitrationPolicy, TabOwner,
    ThrottledA11yAdapter, UiIntent, Unbind, resolve_outliner_tab, resolve_tab,
};
#[cfg(feature = "editor")]
pub use palette::{ActionEntry, CommandPalette, DEFAULT_PALETTE_LIMIT, builtin_actions};
#[cfg(feature = "editor")]
pub use part::{FocusRegionRing, PartFlushReport, PartViewHost, RovingTabIndex};
pub use plan::{
    KanbanBoardView, KanbanColumnKind, LaidOutNode, MAX_PLAN_DAG_BYTES, MAX_PLAN_DAG_EDGES,
    MAX_PLAN_DAG_NODES, ManhattanPoint, PlanBoardModel, PlanDagLayout, PlanEdge, PlanNode,
    PlanNodeRect, PlanProposalReviewModel, PlanViewport, ProposalReviewAction, RoutedPlanEdge,
    VisiblePlanFrame, parse_mermaid_flowchart_to_board, sanitize_mermaid_block,
};
pub use ptc_trace::{
    DEFAULT_PTC_UNDO_TOAST_TTL_MS, MAX_PTC_LABEL_BYTES, MAX_PTC_OUTPUT_PREVIEW_BYTES,
    MAX_PTC_SPAN_PREVIEW_BYTES, MAX_PTC_TRACE_STEPS, PTC_APPROVAL_ESC_MICRO_HINT,
    PtcApprovalBanner, PtcCasSpanRequest, PtcRollbackAction, PtcStatusPill, PtcStepRow,
    PtcTraceStatus, PtcTraceViewModel, action_risk_label, sanitize_ptc_display, trust_rank_label,
};
pub use ref_uri::{
    MAX_SRX_REF_LINE_OR_COL, MAX_SRX_REF_URI_BYTES, SRX_REF_SCHEME, SrxRefUri, SrxRefUriError,
};
pub use shell::{
    DEFAULT_DRAWER_WIDTH_PX, DEFAULT_RAIL_WIDTH_PX, DEFAULT_TERMINAL_HEIGHT_PX,
    DESKTOP_DEFAULT_INSPECTOR_WIDTH_PX, DESKTOP_DEFAULT_RAIL_WIDTH_PX,
    DESKTOP_MAX_INSPECTOR_WIDTH_PX, DESKTOP_MAX_RAIL_WIDTH_PX, DESKTOP_MIN_INSPECTOR_WIDTH_PX,
    DESKTOP_MIN_RAIL_WIDTH_PX, FocusFrame, FocusRestoreStack, LegacyUiV1Snapshot,
    LegacyWorkbenchV1Snapshot, MAX_DRAWER_WIDTH_PX, MAX_FOCUS_RESTORE_DEPTH, MAX_RAIL_WIDTH_PX,
    MAX_TERMINAL_HEIGHT_PX, MAX_WORKBENCH_LAYOUT_V2_BYTES, MIN_CENTER_STAGE_WIDTH_PX,
    MIN_DRAWER_WIDTH_PX, MIN_RAIL_WIDTH_PX, MIN_TERMINAL_HEIGHT_PX, PART_PANE_ID_BASE,
    PART_REGION_COUNT, PartRegion, SurfaceToolKind, ToolBadgeCounts, ToolCapability, ToolId,
    ToolMountRegion, WORKBENCH_LAYOUT_V2_SCHEMA, WorkbenchLayoutV2, surface_tool_capability,
};
pub use srx_proto::{
    MAX_UI_SLOT_NODES, MAX_UI_SLOT_PAYLOAD_BYTES, MAX_UI_SLOT_TEXT_BYTES, UiSlotNode, UiSlotTree,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub use sublime::{
    ImportReport, ImportedSublimeBundle, MAX_SUBLIME_ENTRIES, MAX_SUBLIME_IMPORT_BYTES,
    MAX_SUBLIME_JSON_DEPTH, MAX_SUBLIME_SNIPPET_CONTENT_BYTES, SublimeColorRule,
    SublimeColorScheme, SublimeImportError, SublimeSnippet, import_sublime_color_scheme_jsonc,
    import_sublime_keymap_jsonc, import_sublime_macro_jsonc, import_sublime_project_jsonc,
    import_sublime_snippet_xml, parse_imported_sublime_bundle_toml,
    render_imported_sublime_bundle_toml, render_imported_sublime_toml,
};
pub use term_import::{
    ImportedTerminalConfig, MAX_TERMINAL_CONFIG_BYTES, TerminalImportError, TerminalImportFormat,
    import_terminal_config,
};
pub use text::{
    OverflowBarItem, OverflowBarResult, byte_to_utf16_offset, char_display_width,
    display_cell_width, expand_tabs, pack_overflow_bar, truncate_to_display_width, utf16_len,
    utf16_to_byte_offset,
};
pub use tv::{
    DpadDir, NormalizedTileGrid, SafeViewportRect, TV_OVERSCAN_PERCENT, TV_STALE_THRESHOLD_SECS,
    TileSlot, TvEnrollmentView, TvFocusProfile, TvSanitizedView, TvTileNeighbors,
    canonical_wallboard_grid, overscan_safe_rect,
};
pub use types::{
    AccessPolicyMode, AllowScopedSession, ApprovalDecisionOption, ChatComposerState, ChatMode,
    CommandBlockCard, ComposerCycleMode, ContextAuditSnapshot, ContextSegment, ContextSegmentKind,
    CssTokenControl, DEFAULT_UNDO_TOAST_TTL_MS, DiffHunkRisk, DiffReviewController, DiffScopeMode,
    HeadlessDiffReview, MAX_NAV_HISTORY_ENTRIES, MAX_PARSED_HUNKS, MAX_SLASH_COMMAND_BYTES,
    MAX_SLASH_ROUNDS, MAX_UI_STATE_BYTES, MIN_MERMAID_CONTRAST_PCT, MediaAttachment, MentionKind,
    MermaidThemeTokens, NavHistory, PaneId, PaneKind, PermissionPreset, PreviewPinAnnotation,
    ProjectSettingsOverride, ResourceMetricKind, ResourceSparkline, ReviewFindingCard,
    ReviewHunkEntry, ReviewWalkthroughModel, RowPosition, SettingsSection, SlashCommandArgs,
    SlashDispatchEnvelope, SparklineProvider, StreamLayoutBudget, SurfaceChoice, SurfaceError,
    SurfaceSelector, SwarmSlashCommand, ThreadCardKind, UNIFIED_MAX_DIFF_BYTES, UiStateStore,
    UndoToast, VirtualDiffProjection, VirtualDiffRow, VirtualDiffRowKind, WEB_GPU_REINIT_BUDGET_MS,
    WebGpuFailoverState, WebGpuFallbackReason, WebRenderBackend, WorkspaceMode,
    WorkspaceSettingsModel, classify_hunk_risk, format_ambient_usage_badge,
    parse_swarm_slash_command, standardized_risk_label,
};
#[cfg(feature = "editor")]
pub use vscode_import::{
    ChordCaptureState, ImportedVsCodeKeybinding, ImportedVsCodeSettings, ImportedVsCodeTheme,
    KeybindingEditorModel, KeybindingEditorRow, MAX_IMPORTED_KEYBINDINGS,
    MAX_IMPORTED_THEME_COLORS, MAX_VSCODE_IMPORT_BYTES, SettingSchemaItem, SettingScope,
    SettingValue, SettingsSearchModel, import_vscode_keybindings_jsonc,
    import_vscode_settings_jsonc, import_vscode_theme_jsonc,
};
pub use whiteboard::{
    MAX_PDF_ANNOT_BYTES, MAX_PDF_ANNOTATIONS, MAX_WHITEBOARD_BYTES, MAX_WHITEBOARD_SHAPES,
    PdfAnnotKind, PdfAnnotation, PdfAnnotationSidecar, WhiteboardDocument, WhiteboardShape,
    WhiteboardShapeKind, import_logseq_edn_whiteboard, parse_pdf_annot_yaml, parse_whiteboard_yaml,
    pdf_annot_rel_path, render_pdf_annot_yaml, render_whiteboard_yaml, whiteboard_rel_path,
};
pub use widgets::{
    MAX_TREE_INDENT_DEPTH, MAX_TREE_NODES, ModalLayoutModel, ModalRect, TextInputModel,
    VirtualTreeModel, VirtualTreeNode,
};
#[cfg(feature = "editor")]
pub use workbench::{
    BottomPanelState, BottomPanelTab, BreadcrumbItem, BreadcrumbKind, BreadcrumbTrail,
    CenteredLayoutState, ContextMenuState, EditorGrid, EditorGroup, EditorGroupId, EditorTab,
    EditorTabId, MAX_BREADCRUMBS, MAX_EDITOR_GROUPS, MAX_NAMED_LAYOUTS, MAX_QUICK_PICK_ITEMS,
    MAX_TABS_PER_GROUP, MenuBarSection, MenuItemEntry, NamedLayout, NamedLayoutRegistry,
    QuickAccessPrefix, QuickInputState, QuickPickItem, SecondarySideBarState, SplitAxis,
    ZenModeSnapshot, ZenModeState, parse_quick_access_query,
};
pub use workspace_layout::{ClampedDocks, clamp_dock_widths};
pub use workspace_layout::{
    DockPanelKind, DockSide, DockState, EditorTabItem, MAX_MULTI_SELECT_TABS_DESKTOP,
    MAX_MULTI_SELECT_TABS_TUI, MAX_PANES, MAX_SPLIT_DEPTH, MAX_TABS_PER_PANE, PaneGroup,
    PaneSplitAxis, SplitNode, WorkspaceSplitState, toggle_multi_select_tab,
};
#[cfg(feature = "editor")]
pub use zed_config::{
    ImportedZedDebugConfigs, ImportedZedSettings, ImportedZedThemeFamily, MAX_ZED_CONFIG_BYTES,
    MAX_ZED_DEBUG_CONFIGS, MAX_ZED_KEYBINDINGS, MAX_ZED_SNIPPETS, MAX_ZED_TAB_SIZE,
    MAX_ZED_THEME_PLAYERS, ZedAutosave, ZedBaseKeymap, ZedCursorShape, ZedDebugConfig,
    ZedDebugRequest, ZedFormatOnSave, ZedKeymapBinding, ZedLanguageOverride, ZedLayoutStyle,
    ZedLineHeight, ZedPlayerColor, ZedSettings, ZedShowWhitespaces, ZedSnippetCatalog,
    ZedSnippetEntry, ZedSoftWrap, ZedThemeAppearance, ZedThemeMode, ZedThemeSelection,
    ZedThemeVariant, import_zed_debug_jsonc, import_zed_keymap_jsonc, import_zed_settings_jsonc,
    import_zed_snippets_jsonc, import_zed_theme_jsonc, merge_zed_settings,
    preset_bindings_for_base_keymap,
};
