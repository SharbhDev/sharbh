#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Headless `wasm32`-clean UI models, layout, TV grid, plan DAG, chat DAG, MCP host, and `.srxcap`.

#[cfg(feature = "kit-ade")]
pub mod airgap;
#[cfg(feature = "kit-ade")]
pub mod assurance;
#[cfg(feature = "kit-ade")]
pub mod blobs;
#[cfg(feature = "kit-shell")]
pub mod breakpoints;
#[cfg(feature = "kit-ade")]
pub mod catalog;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch10;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch10_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch11;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch11_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch12;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch12_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch3;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch3_streams;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch4;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch4_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch5;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch5_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch6;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch6_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch7;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch7_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch8;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch8_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch9;
#[cfg(feature = "kit-ade")]
pub mod catalog_batch9_composites;
#[cfg(feature = "kit-ade")]
pub mod catalog_shadcn_atoms;
#[cfg(feature = "kit-ade")]
pub mod catalog_shadcn_chat;
#[cfg(feature = "kit-ade")]
pub mod catalog_shadcn_chrome;
#[cfg(feature = "kit-ade")]
pub mod catalog_shadcn_forms;
#[cfg(feature = "kit-ade")]
pub mod catalog_shadcn_nav;
#[cfg(feature = "kit-shell")]
pub mod chat_ade;
#[cfg(feature = "kit-shell")]
pub use chat_ade::{chat_layout_budget_from_stream, trust_level_from_proto};
pub use sutrh::chat_dag;
#[cfg(feature = "kit-ade")]
pub mod components;
#[cfg(feature = "kit-ade")]
pub mod composites;
#[cfg(feature = "kit-ade")]
pub mod controls;
#[cfg(feature = "kit-shell")]
pub mod density;
#[cfg(feature = "kit-ade")]
pub mod eval;
#[cfg(feature = "kit-ade")]
pub mod focus;
#[cfg(feature = "kit-shell")]
pub mod fonts;
#[cfg(feature = "kit-ade")]
pub mod grounding;
pub use sutrh::hooks;
#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
pub mod hotexit;
#[cfg(feature = "kit-shell")]
pub mod i18n;
#[cfg(feature = "kit-ade")]
pub mod identity;
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub mod logseq;
pub use sutrh::markdown;
#[cfg(all(feature = "kit-ade", feature = "mcp-host"))]
pub mod mcp_host;
#[cfg(feature = "kit-ade")]
pub mod mesh;
#[cfg(feature = "kit-shell")]
pub mod morph;
#[cfg(feature = "kit-ade")]
pub mod outliner;
#[cfg(feature = "editor")]
pub mod overlay;
#[cfg(feature = "editor")]
pub mod palette;
#[cfg(feature = "editor")]
pub mod part;
#[cfg(feature = "kit-ade")]
pub mod plan;
#[cfg(feature = "kit-ade")]
pub mod presentation;
#[cfg(feature = "kit-ade")]
pub mod ptc_trace;
#[cfg(feature = "kit-ade")]
pub mod ref_uri;
#[cfg(feature = "kit-ade")]
pub mod roam;
mod secret_compat;
#[cfg(feature = "kit-ade")]
pub mod shadcn_map;
pub use chat_dag::{
    CHAT_CAS_SPILL_THRESHOLD_BYTES, CHAT_REPLAY_RING_CAPACITY, CasSpillRecord, CasSpillSink,
    ChatDagError, ChatEnvelope, ChatInputEvent, ChatLayoutBudget, ChatNode, ChatNodeKind,
    ChatNodeSnapshot, ChatProjectionItem, ConversationDag, TruncatingCasSpillSink, TrustLevel,
};
pub use hooks::{
    AirgapDenyGuard, DenyAllGate, EgressDecision, EgressGuard, EngineClock, EngineDiagEvent,
    EngineTelemetrySink, FALLBACK_SECRET_PREFIXES, LinearFallbackRedactor, NoopTelemetrySink,
    PolicyDecision, PolicyGate, PolicyIntent, RedactionOutcome, SecretRedactor, SsrfPolicy,
    StaticClock, StepClock, is_invisible_format, is_invisible_or_control, strip_bidi_controls,
    strip_unsafe_ui_chars,
};
pub use markdown::{
    HighlightedCodeLine, IncrementalMarkdownDoc, MAX_LINK_URL_BYTES, MAX_MARKDOWN_TAIL_BYTES,
    MarkdownBlock, MdBlockDelta, SyntaxSpan, ToolRowStatus, fence_lang_to_synthetic_path,
    tail_in_open_code_fence, tool_status_label, validate_markdown_link,
};
pub use secret_compat::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
#[cfg(feature = "kit-ade")]
pub mod shell;
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub mod sublime;
#[cfg(feature = "kit-ade")]
pub mod tabs;
#[cfg(feature = "kit-ade")]
pub mod term_import;
#[cfg(feature = "kit-ade")]
pub mod terminal_cursor;
#[cfg(feature = "kit-ade")]
pub mod text;
#[cfg(all(feature = "kit-ade", feature = "tv"))]
pub mod tv;
#[cfg(feature = "kit-shell")]
pub mod types;
#[cfg(feature = "editor")]
pub mod vscode_import;
#[cfg(feature = "kit-ade")]
pub mod whiteboard;
#[cfg(feature = "kit-ade")]
pub mod widgets;
#[cfg(feature = "editor")]
pub mod workbench;
#[cfg(feature = "kit-ade")]
pub mod workspace_layout;
#[cfg(feature = "editor")]
pub mod zed_config;

#[cfg(feature = "kit-ade")]
pub use airgap::{
    AIRGAP_BADGE_LOCAL, AirgapExportReceiptView, AirgapSurfaceView, DTN_TELEMETRY_WIRE_BYTES,
    DTN_TRANSPORT_WIRE_DISABLED, DTN_TRANSPORT_WIRE_GATT, DTN_TRANSPORT_WIRE_L2CAP_COC,
    OPTICAL_FRONTIER_MAX_FRAMES, OpticalFrontierSurfaceView, PROXIMITY_BADGE_ACTIVE,
    PROXIMITY_CONTROLLER_POWER_DISCLOSURE, PROXIMITY_HOSTNAME_EXPOSURE_WARNING,
    PROXIMITY_OVERSIZE_FALLBACK_HINT, ProximityPairingSheetView, ProximitySurfaceView,
    sanitize_lane_b_display,
};
#[cfg(feature = "kit-ade")]
pub use assurance::{AssuranceBannerTone, AssuranceBannerViewModel, format_assurance_banner};
#[cfg(feature = "kit-ade")]
pub use blobs::{
    BlobExplainView, BlobSurfaceView, BlobTransferRow, BlobUiIntent, MAX_BLOB_LABEL_BYTES,
    MAX_BLOB_REASON_BYTES, MAX_BLOB_SURFACE_ENTRIES, sanitize_blob_display,
};
#[cfg(feature = "kit-shell")]
pub use breakpoints::{BreakpointClass, LayoutMetrics, LayoutPane, LayoutTree};
#[cfg(feature = "kit-ade")]
pub use catalog::{
    AccordionGroupModel, AccordionSection, CrumbSegment, CrumbTrailModel, DataTableModel,
    DialogSheetModel, MAX_ACCORDION_SECTIONS, MAX_ACCORDION_TEXT_BYTES, MAX_CRUMB_LABEL_BYTES,
    MAX_CRUMB_SEGMENTS, MAX_DIALOG_TEXT_BYTES, MAX_PROGRESS_BPS, MAX_PROGRESS_LABEL_BYTES,
    MAX_SPARKLINE_SAMPLES, MAX_TABLE_CELL_BYTES, MAX_TABLE_COLUMNS, MAX_TABLE_ROWS,
    ProgressMeterModel, SortOrder, TableColumn, TableRow,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch3::{
    ChipGroupModel, ChipItem, ContextMenuModel, MAX_CHIP_LABEL_BYTES, MAX_CHIPS, MAX_MENU_ITEMS,
    MAX_MENU_TEXT_BYTES, MAX_STEPPER_LABEL_BYTES, MAX_STEPPER_UNIT_BYTES, MenuItem, MenuItemKind,
    NumericStepperModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch3_streams::{
    LogEntry, LogLevel, LogStreamViewerModel, MAX_LOG_ENTRIES, MAX_LOG_MESSAGE_BYTES,
    MAX_SHORTCUT_ENTRIES, MAX_SHORTCUT_TEXT_BYTES, ShortcutEntry, ShortcutHelpSheetModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch4::{
    MAX_PAGINATION_LABEL_BYTES, MAX_PAGINATION_PAGES, MAX_RADIO_LABEL_BYTES, MAX_RADIO_OPTIONS,
    MAX_SLIDER_LABEL_BYTES, MAX_SLIDER_UNIT_BYTES, PaginationBarModel, RadioGroupModel,
    RadioOption, RadioOrientation, RangeSliderModel, SliderThumb,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch4_composites::{
    AlertBannerModel, MAX_ALERT_TEXT_BYTES, MAX_INSPECTOR_ROWS, MAX_INSPECTOR_TEXT_BYTES,
    PropertyEntry, PropertyInspectorModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch5::{
    ComboboxModel, MAX_COMBOBOX_OPTIONS, MAX_COMBOBOX_QUERY_BYTES, MAX_SEGMENT_LABEL_BYTES,
    MAX_SEGMENTS, MAX_TEXT_AREA_LINE_BYTES, MAX_TEXT_AREA_LINES, MAX_TEXT_AREA_TOTAL_BYTES,
    SegmentItem, SegmentedControlModel, TextAreaModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch5_composites::{
    KpiStatCardModel, MAX_STAT_SAMPLES, MAX_STAT_TEXT_BYTES, MAX_TOOLTIP_BYTES, TooltipPopoverModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch6::{
    DEFAULT_SPLITTER_STEP_BP, EmptyStateCardModel, MAX_EMPTY_STATE_TEXT_BYTES,
    MAX_SEARCH_PLACEHOLDER_BYTES, MAX_SEARCH_QUERY_BYTES, MAX_SPLITTER_LABEL_BYTES,
    MAX_SPLITTER_STEP_BP, MIN_SPLITTER_STEP_BP, SearchFilterBarModel, SplitDividerModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch6_composites::{
    MAX_PANEL_LINE_BYTES, MAX_PANEL_LINES, MAX_TAB_PANELS, MAX_WIZARD_STEPS, MAX_WIZARD_TEXT_BYTES,
    StepperWizardModel, TabPanelContainerModel, TabPanelPage, WizardOrientation, WizardStep,
    WizardStepStatus,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch7::{
    CalendarDate, CalendarGridModel, ColorSwatch, ColorSwatchPickerModel, MAX_CALENDAR_LABEL_BYTES,
    MAX_CALENDAR_YEAR, MAX_COLOR_SWATCHES, MAX_SWATCH_COLUMNS, MAX_SWATCH_LABEL_BYTES,
    MIN_CALENDAR_YEAR, days_in_month, is_leap_year, weekday_sun0,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch7_composites::{
    DrawerEdge, DrawerSheetModel, KanbanBoardModel, KanbanCard, KanbanColumn, KanbanPriority,
    MAX_DRAWER_LINES, MAX_DRAWER_TEXT_BYTES, MAX_KANBAN_CARDS, MAX_KANBAN_COLUMNS,
    MAX_KANBAN_TEXT_BYTES, MAX_TERMINAL_LINE_BYTES, MAX_TERMINAL_LINES, TerminalLine,
    TerminalLineKind, TerminalPaneModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch8::{
    HotkeyRecorderModel, KeyBinding, MAX_HOTKEY_LABEL_BYTES, MAX_RATING_LABEL_BYTES,
    MAX_RATING_STARS, MAX_TIME_LABEL_BYTES, RatingControlModel, TimeFieldSegment, TimeInputModel,
    TimeValue,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch8_composites::{
    ChartBar, MAX_CHART_BARS, MAX_CHART_LABEL_BYTES, MAX_NOTIFICATION_TEXT_BYTES,
    MAX_NOTIFICATIONS, MetricBarChartModel, NotificationCenterModel, NotificationEntry,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch9::{
    AvatarBadgeModel, MAX_AVATAR_NAME_BYTES, MAX_AVATAR_ROLE_BYTES, MAX_PIN_CELLS,
    MAX_PIN_LABEL_BYTES, MAX_SKELETON_LABEL_BYTES, MAX_SKELETON_ROWS, MIN_PIN_CELLS,
    PinCodeInputModel, PresenceStatus, SkeletonPlaceholderModel, SkeletonVariant,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch9_composites::{
    DropRejectReason, DroppedFile, FileDropZoneModel, MAX_DROP_EXTENSIONS, MAX_DROP_FILES,
    MAX_DROP_NAME_BYTES, MAX_MARKDOWN_LINE_BYTES, MAX_MARKDOWN_LINES, MarkdownBlockKind,
    MarkdownLine, MarkdownViewerModel, format_size_bytes, parse_markdown_lines,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch10::{
    CollapsibleSectionModel, GaugeZone, MAX_COLLAPSIBLE_LINES, MAX_COLLAPSIBLE_TEXT_BYTES,
    MAX_METER_LABEL_BYTES, MAX_METER_UNIT_BYTES, MAX_TAG_BYTES, MAX_TAG_ITEMS, MAX_TAG_LABEL_BYTES,
    MeterGaugeModel, TagInputModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch10_composites::{
    CommandBarItem, CommandBarItemKind, CommandBarModel, MAX_COMMAND_BAR_ITEMS,
    MAX_COMMAND_LABEL_BYTES, MAX_TIMELINE_EVENTS, MAX_TIMELINE_TEXT_BYTES, TimelineEvent,
    TimelineFeedModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch11::{
    CopyableCodeChipModel, DualRangeSliderModel, LinkButtonModel, LinkTargetKind,
    MAX_COPY_LABEL_BYTES, MAX_COPY_VALUE_BYTES, MAX_DUAL_SLIDER_LABEL_BYTES,
    MAX_DUAL_SLIDER_UNIT_BYTES, MAX_LINK_HREF_BYTES, MAX_LINK_LABEL_BYTES, RangeThumb,
    validate_safe_href,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch11_composites::{
    JsonTreeInspectorModel, JsonTreeNode, JsonValueKind, MAX_JSON_DEPTH, MAX_JSON_NODES,
    MAX_JSON_TEXT_BYTES, MAX_TRANSFER_ITEMS, MAX_TRANSFER_LABEL_BYTES, TransferItem,
    TransferListModel, TransferSide,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch12::{
    BentoCard, BentoGridModel, GaugeMetric, GaugeTone, MAX_BENTO_CARDS, MAX_BENTO_TEXT_BYTES,
    MAX_GAUGE_METRICS, MAX_GAUGE_TEXT_BYTES, RadialGaugeStripModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_batch12_composites::{
    ComparisonMatrixModel, ComparisonMode, ComparisonRow, CtaBadge, IslandCtaCardModel,
    MAX_COMPARE_ROWS, MAX_COMPARE_TEXT_BYTES, MAX_CTA_BADGES, MAX_CTA_TEXT_BYTES,
    MAX_PIPELINE_STAGES, MAX_STAGE_TEXT_BYTES, PipelineFlowDiagramModel, PipelineStage,
};
#[cfg(feature = "kit-ade")]
pub use catalog_shadcn_atoms::{
    AspectRatioBoxModel, BadgeTone, DirectionScopeModel, FieldLabelModel, KbdChordModel,
    MAX_KIT_ATOM_BYTES, SeparatorRuleModel, SpinnerIndicatorModel, StatusBadgeModel, TextDirection,
    TypeBlockModel, TypeRole,
};
#[cfg(feature = "kit-ade")]
pub use catalog_shadcn_chat::{
    AttachmentCardModel, ChatBubbleModel, ChatMarkerModel, ChatMessageModel, CodeBlockPaneModel,
    MAX_KIT_CHAT_BYTES, MAX_KIT_CHAT_ITEMS, MessageScrollerModel, QuestionnaireFormModel,
    TracePanelModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_shadcn_chrome::{
    AlertDialogModel, ContentCardModel, DropdownMenuModel, HoverCardModel, MAX_KIT_CHROME_BYTES,
    MAX_KIT_MENU_ITEMS, MenuBarModel, NavigationMenuModel, OverlayPopoverModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_shadcn_forms::{
    FormFieldModel, InputGroupModel, MAX_KIT_FORM_BYTES, MAX_NATIVE_SELECT_OPTIONS,
    NativeSelectModel,
};
#[cfg(feature = "kit-ade")]
pub use catalog_shadcn_nav::{
    AppSidebarModel, CarouselPagerModel, DatePickerFieldModel, ListItemRowModel, MAX_KIT_NAV_BYTES,
    MAX_KIT_NAV_ITEMS,
};
#[cfg(feature = "kit-ade")]
pub use components::{
    APPROVAL_ESC_HINT, DRAG_DEADZONE_PX, EscOutcome, EscPrecedence, FocusModality, LocalEditGuard,
    MAX_LOCAL_EDIT_BYTES, MAX_PREEDIT_CLAUSES, MAX_SELECTED_ITEMS, MAX_TEXT_FIELD_BYTES,
    MAX_TEXT_FIELD_META_BYTES, MODAL_COOLDOWN_MS, ModalConfirmInput, PointerCapture, PreeditClause,
    PreeditState, SelectionModel, TextFieldModel, TextFieldValidation, fold_text_ascii,
    is_unsafe_ui_char, should_show_focus_ring,
};
#[cfg(feature = "kit-ade")]
pub use composites::{
    MAX_PRANGRI_TREE_DEPTH, MAX_PRANGRI_TREE_NODES, MAX_SELECT_LABEL_BYTES, MAX_SELECT_OPTIONS,
    MAX_STATUS_SEGMENTS, MAX_THEME_PICKER_LABEL_BYTES, MAX_TOAST_BYTES, MAX_TOASTS,
    MAX_TREE_LABEL_BYTES, MAX_VISUAL_INDENT, SelectModel, StatusSegment, StatusToastBarModel,
    ThemePickerModel, ToastItem, ToastSeverity, TreeNodeModel, TreeViewModel,
};
#[cfg(feature = "kit-ade")]
pub use controls::{
    ActionItemModel, ActionListModel, ActionListOrientation, ButtonBarModel,
    MAX_ACTION_LABEL_BYTES, MAX_ACTION_LIST_ITEMS, MAX_SPLIT_RATIO_BP, MAX_SPLIT_TABS,
    MAX_TAB_LABEL_BYTES, MAX_TOGGLE_LABEL_BYTES, MIN_SPLIT_RATIO_BP, SPLIT_COLLAPSE_WIDTH_PX,
    SplitTabItem, SplitTabOrientation, SplitTabStripModel, ToggleKind, ToggleModel,
    sanitize_bounded_ui_text,
};
#[cfg(feature = "kit-shell")]
pub use density::{
    AppearanceResolvedEvent, CANONICAL_SURFACE_DEFAULTS, CHROME_DISMISS_GRACE_MS,
    CHROME_REVEAL_DWELL_MS, CHROME_ZONE0_DWELL_MS, ChromePolicyInput, ChromePolicyOverride,
    ChromePolicySurface, ChromePosture, ChromeRevealTrigger, DENSITY_UNIT_PX, DensityClampReason,
    DensityMetrics, DensityResolution, DensitySource, DensityTransitionRecord,
    EphemeralSurfaceMask, MAX_DENSITY_TRANSITION_RECORDS, MinimalShellState, PillPaddingMetrics,
    ResolvedChromePolicy, ResolvedWindowControls, ShellDrawerIntent, SurfaceDefaults,
    ThemePolarityMode, TuiDensitySpacing, UiDensity, WindowChromePlatform, WindowControlsInput,
    WindowDecorationMode, Zone0PinReason, canonical_density_vectors_yaml,
    canonical_minimal_chrome_vectors_yaml, density_metrics, detect_terminal_prefers_dark,
    detect_terminal_prefers_dark_from_colorfgbg, effective_touch_target_android_dp,
    effective_touch_target_pt, effective_tui_density, effective_tui_density_for_layout,
    morph_badge_radius_px, morph_card_radius_px, morph_control_radius_px, morph_inner_radius_px,
    morph_pill_radius_px, pill_padding_metrics, resolve_chrome_policy, resolve_effective_density,
    resolve_sharbh_theme_slug, resolve_window_controls,
};
#[cfg(feature = "kit-ade")]
pub use eval::{
    EvalCaseSummary, EvalGateStatus, EvalGateView, MAX_EVAL_CASES, MAX_EVAL_LABEL_BYTES,
};
#[cfg(feature = "kit-ade")]
pub use focus::{DEFAULT_FOCUS_IDLE_CUTOFF_MS, FocusTimer};
#[cfg(feature = "kit-shell")]
pub use fonts::{
    DesktopFontProfile, FontFallbackReason, MAX_SIDECAR_FONT_BYTES, ResolvedFontProfile,
    SHARBH_GO_EXPECTED_FILES, SHARBH_NF_EXPECTED_FILES, VerifiedSidecarFont, audit_ttf_cleanroom,
    default_sidecar_font_dirs, load_verified_sidecar_font_bytes, parse_manifest_hashes,
    read_user_global_font_profile, read_user_global_font_profile_from_text,
    resolve_desktop_font_profile, sha256_hex, user_font_install_dir,
};
#[cfg(feature = "kit-ade")]
pub use grounding::{
    extract_grounding_candidates, sanitize_and_validate_tool_why, truncate_utf8_bytes,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
pub use hotexit::{
    HOT_EXIT_MAX_BUFFER_COMPACT_BYTES, HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES,
    HOT_EXIT_MAX_QUARANTINE_FILES, HOT_EXIT_MAX_TOTAL_BYTES, HOT_EXIT_SCHEMA_VERSION,
    HotExitDeltaEntry, HotExitError, HotExitManifest, decode_manifest, encode_manifest_checked,
    profile_hash_8hex, read_manifest_or_quarantine, write_manifest_atomic,
};
#[cfg(feature = "kit-shell")]
pub use i18n::{
    I18nCatalog, LocaleTag, MAX_FORMATTED_I18N_BYTES, MAX_LOCALE_PACKS, MAX_LOCALE_TAG_BYTES,
    MAX_PACK_BYTES, MAX_PACK_ENTRIES, TranslationPack,
};
#[cfg(feature = "kit-ade")]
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
#[cfg(all(feature = "kit-ade", feature = "mcp-host"))]
pub use mcp_host::{
    DefaultMcpAppHost, MAX_ACTIVE_WIDGET_MOUNTS, MAX_SHELL_PERF_RECORDS, MAX_SRXCAP_DIR_BYTES,
    MAX_SRXCAP_RING_BYTES, MAX_WIDGET_FRAME_BYTES, MAX_WIDGET_MSGS_PER_SEC, McpAppCapability,
    McpAppHost, McpAppManifest, McpAppUri, PluginApprovalBuckets, PluginApprovalPrompt,
    PluginApprovalSurfacePlan, ShellBootTelemetry, ShellPerfMetric, ShellPerfRecord, SrxCapRing,
    TuiFallbackNode, UiTelemetryEvent, UiTelemetrySink, plan_plugin_approval_for_surface,
    render_ui_slot_tree_html, render_ui_slot_tree_plain, tui_fallback_to_ui_slot_tree,
    validate_ui_slot_tree,
};
#[cfg(feature = "kit-ade")]
pub use mesh::{MeshBannerState, MeshPeerBadge, MeshUiIntent};
#[cfg(feature = "kit-shell")]
pub use morph::{
    BACKDROP_VIBRANCY_MAX_HZ, BACKOFF_WINDOW_MS, BASE_COOLDOWN_MS, BackdropMode, Bps,
    CRITICAL_AVAILABLE_RAM_BYTES, CRITICAL_PSI_BPS, CRITICAL_VRAM_FREE_BYTES,
    CRITICAL_VRAM_USAGE_BPS, ClampReason, DEFAULT_CHROME_OPACITY_PCT, DEFAULT_REFRESH_MHZ,
    DisplayColorSpace, EFFECT_MIX_FULL_BPS, ELEVATED_AVAILABLE_RAM_BYTES, ELEVATED_PSI_BPS,
    ELEVATED_VRAM_FREE_BYTES, ELEVATED_VRAM_USAGE_BPS, EWMA_WEIGHT_BPS, EffectIntent,
    EffectiveBackdropPresentation, ExternalPressureEvent, FidelityAdapterKind,
    FidelityBackdropMode, FidelityClampMask, FidelityControlState, FidelityEffectIntent,
    FidelityHostSnapshot, FidelityMode, FidelityPolicyKernel, FidelityPowerSource,
    FidelityPressureEvent, FidelityProbeHealth, FidelityProbeHealthMap, FidelityProfile,
    FidelityRemoteKind, FidelityShaderPass, FidelityStartupVerdict, FidelityThermalLevel,
    FidelityTransitionRecord, GpuAdapterKind, HISTOGRAM_BINS, HostCapabilitySnapshot,
    HostPolicyCeiling, LatchedBackdropCap, MAX_MORPH_TRANSITION_RECORDS, MAX_MOTION_HORIZON_MS,
    MIN_MODAL_BLUR_APCA_LC, MorphClampDiagnostic, MorphDiagnosticsSnapshot, MorphPolicyEngine,
    MorphSliderState, MorphTransitionRecord, NON_CRITICAL_RATE_LIMIT_MS, OffscreenTargetBudget,
    PowerSource, ProbeHealth, ProbeHealthMap, RefreshRate, RemoteKind, SOFT_FADE_MS,
    STABILITY_STEP_UP_MS, SUSTAINED_MISS_MS, ShaderFaultBreaker, ShaderPassId,
    SurfaceFidelityBounds, SurfaceProfilePref, THEME_COUNT, THEME_SCRIM_MIN_BPS, ThermalLevel,
    TierCapabilities, TierRange, TumblingHistogram, UserSurfaceConfig, VramPressureLevel,
    VrrTearingMode, WINDOW_MS, YieldSignal, apply_vram_pressure_to_control_state,
    clamp_chrome_opacity_pct, classify_vram_pressure, evaluate_phase_b_shader_pass,
    format_golden_vectors_yaml, latch_backdrop_cap, probe_health_mask,
    read_user_global_surface_config_from_text, resolve_backdrop_vibrancy, resolve_vrr_tearing_mode,
    target_budget_us, theme_scrim_min_bps, tier_capabilities, update_surface_config_toml,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "kit-shell"))]
pub use morph::{
    read_user_global_surface_config, user_global_surface_config_path,
    write_user_global_surface_config, write_user_surface_config,
};
#[cfg(feature = "kit-ade")]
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
pub use part::{FocusRegionRing, PartFlushReport, PartViewHost};
#[cfg(feature = "kit-ade")]
pub use plan::{
    KanbanBoardView, KanbanColumnKind, LaidOutNode, MAX_PLAN_DAG_BYTES, MAX_PLAN_DAG_EDGES,
    MAX_PLAN_DAG_NODES, ManhattanPoint, PlanBoardModel, PlanDagLayout, PlanEdge, PlanNode,
    PlanNodeRect, PlanProposalReviewModel, PlanViewport, ProposalReviewAction, RoutedPlanEdge,
    VisiblePlanFrame, parse_mermaid_flowchart_to_board, sanitize_mermaid_block,
};
#[cfg(feature = "kit-ade")]
pub use presentation::{
    AgentInspectorViewModel, InspectorEdgeRow, PresentationError, TurnConditionViewModel,
    presentation_to_ref_uri, validate_presentation_span,
};
#[cfg(feature = "kit-ade")]
pub use ptc_trace::{
    DEFAULT_PTC_UNDO_TOAST_TTL_MS, MAX_PTC_LABEL_BYTES, MAX_PTC_OUTPUT_PREVIEW_BYTES,
    MAX_PTC_SPAN_PREVIEW_BYTES, MAX_PTC_TRACE_STEPS, PTC_APPROVAL_ESC_MICRO_HINT,
    PtcApprovalBanner, PtcCasSpanRequest, PtcRollbackAction, PtcStatusPill, PtcStepRow,
    PtcTraceStatus, PtcTraceViewModel, action_risk_label, sanitize_ptc_display, trust_rank_label,
};
#[cfg(feature = "kit-ade")]
pub use ref_uri::{
    MAX_SRX_REF_LINE_OR_COL, MAX_SRX_REF_URI_BYTES, SRX_REF_SCHEME, SrxRefUri, SrxRefUriError,
};
#[cfg(feature = "kit-ade")]
pub use roam::{
    ROAM_ONBOARDING_STEPS, RoamFrameRequest, RoamFrameResponse, RoamReturnsDoc, RoamSessionInfoTab,
    RoamWidgetSlot, RoamWorkspaceState,
};
#[cfg(feature = "kit-ade")]
pub use shadcn_map::{
    SHADCN_PARITY_MAP, ShadcnParityEntry, catalog_id_for_shadcn, shadcn_names_for_catalog_id,
};
#[cfg(feature = "kit-ade")]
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
#[cfg(feature = "kit-shell")]
pub use srx_proto::{
    MAX_UI_SLOT_NODES, MAX_UI_SLOT_PAYLOAD_BYTES, MAX_UI_SLOT_TEXT_BYTES, UiSlotNode, UiSlotTree,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub use sublime::{
    ImportReport, ImportedSublimeBundle, MAX_SUBLIME_ENTRIES, MAX_SUBLIME_IMPORT_BYTES,
    MAX_SUBLIME_JSON_DEPTH, MAX_SUBLIME_SNIPPET_CONTENT_BYTES, SublimeColorRule,
    SublimeColorScheme, SublimeEditorSettings, SublimeImportError, SublimeResolvedTokenStyle,
    SublimeSnippet, extract_sublime_editor_settings, import_sublime_color_scheme_jsonc,
    import_sublime_keymap_jsonc, import_sublime_macro_jsonc, import_sublime_project_jsonc,
    import_sublime_snippet_xml, load_sublime_bundle_file, parse_imported_sublime_bundle_toml,
    render_imported_sublime_bundle_toml, render_imported_sublime_toml,
};
#[cfg(feature = "kit-ade")]
pub use tabs::{
    APPROVAL_BEACON_SLOT_PX, BASE_TOP_BAR_HEIGHT_PX, ChromeLayoutInput, ChromeLayoutOutput,
    ChromeLayoutSolver, EDGE_HOT_ZONE_PX, HOVER_CLOSE_DELAY_MS, HOVER_OPEN_DELAY_MS,
    MACOS_TRAFFIC_LIGHT_FULLSCREEN_PX, MACOS_TRAFFIC_LIGHT_WINDOWED_PX, MIN_DRAG_CORRIDOR_PX,
    MIN_SWIPE_DISTANCE_PX, MIN_TAB_WIDTH_PX, READING_COLUMN_PX, RovingTabIndex, SwipeDecision,
    TabStripOrientation, TabStripRevealTrigger, TabStripState, TabStripVisibility,
    evaluate_two_finger_swipe,
};
#[cfg(feature = "kit-ade")]
pub use term_import::{
    ImportedTerminalConfig, MAX_TERMINAL_CONFIG_BYTES, TerminalImportError, TerminalImportFormat,
    import_terminal_config,
};
#[cfg(feature = "kit-ade")]
pub use terminal_cursor::{
    CursorResetReason, CursorUpdate, TerminalCursorTracker, pty_cursor_resync_total,
};
#[cfg(feature = "kit-ade")]
pub use text::{
    OverflowBarItem, OverflowBarResult, byte_to_utf16_offset, char_display_width,
    display_cell_width, expand_tabs, pack_overflow_bar, sanitize_presenter_text,
    truncate_to_display_width, utf16_len, utf16_to_byte_offset,
};
#[cfg(all(feature = "kit-ade", feature = "tv"))]
pub use tv::{
    NormalizedTileGrid, SafeViewportRect, TV_OVERSCAN_PERCENT, TV_STALE_THRESHOLD_SECS, TileSlot,
    TvEnrollmentView, TvFocusProfile, TvSanitizedView, TvTileNeighbors, canonical_wallboard_grid,
    overscan_safe_rect,
};
#[cfg(feature = "kit-shell")]
pub use types::{
    AccessPolicyMode, AllowScopedSession, ApprovalDecisionOption, ChatComposerState, ChatMode,
    CommandBlockCard, ComposerCycleMode, ContextAuditSnapshot, ContextSegment, ContextSegmentKind,
    CssTokenControl, DEFAULT_UNDO_TOAST_TTL_MS, DiffHunkRisk, DiffReviewController, DiffScopeMode,
    DpadDir, HeadlessDiffReview, MAX_NAV_HISTORY_ENTRIES, MAX_PARSED_HUNKS,
    MAX_SLASH_COMMAND_BYTES, MAX_SLASH_ROUNDS, MAX_UI_STATE_BYTES, MIN_MERMAID_CONTRAST_PCT,
    MediaAttachment, MentionKind, MermaidThemeTokens, NavHistory, PaneId, PaneKind,
    PermissionPreset, PreviewPinAnnotation, ProjectSettingsOverride, ResourceMetricKind,
    ResourceSparkline, ReviewFindingCard, ReviewHunkEntry, ReviewWalkthroughModel, RowPosition,
    SettingsSection, SlashCommandArgs, SlashDispatchEnvelope, SparklineProvider,
    StreamLayoutBudget, SurfaceChoice, SurfaceError, SurfaceSelector, SwarmSlashCommand,
    ThreadCardKind, UNIFIED_MAX_DIFF_BYTES, UiStateStore, UndoToast, VirtualDiffProjection,
    VirtualDiffRow, VirtualDiffRowKind, WEB_GPU_REINIT_BUDGET_MS, WebGpuFailoverState,
    WebGpuFallbackReason, WebRenderBackend, WorkspaceMode, WorkspaceSettingsModel,
    classify_hunk_risk, format_ambient_usage_badge, parse_swarm_slash_command, setting_config_key,
    setting_sync_scope, standardized_risk_label, sync_scope_badge,
};
#[cfg(feature = "editor")]
pub use vscode_import::{
    ChordCaptureState, ImportedVsCodeKeybinding, ImportedVsCodeSettings, ImportedVsCodeTheme,
    KeybindingEditorModel, KeybindingEditorRow, MAX_IMPORTED_KEYBINDINGS,
    MAX_IMPORTED_THEME_COLORS, MAX_VSCODE_IMPORT_BYTES, SettingSchemaItem, SettingScope,
    SettingValue, SettingsSearchModel, import_vscode_keybindings_jsonc,
    import_vscode_settings_jsonc, import_vscode_theme_jsonc,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "editor"))]
pub use whiteboard::import_logseq_edn_whiteboard;
#[cfg(feature = "kit-ade")]
pub use whiteboard::{
    MAX_PDF_ANNOT_BYTES, MAX_PDF_ANNOTATIONS, MAX_WHITEBOARD_BYTES, MAX_WHITEBOARD_SHAPES,
    PdfAnnotKind, PdfAnnotation, PdfAnnotationSidecar, WhiteboardDocument, WhiteboardShape,
    WhiteboardShapeKind, parse_pdf_annot_yaml, parse_whiteboard_yaml, pdf_annot_rel_path,
    render_pdf_annot_yaml, render_whiteboard_yaml, whiteboard_rel_path,
};
#[cfg(feature = "kit-ade")]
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
#[cfg(feature = "kit-ade")]
pub use workspace_layout::{ClampedDocks, clamp_dock_widths};
#[cfg(feature = "kit-ade")]
pub use workspace_layout::{
    DockPanelKind, DockSide, DockState, EditorTabItem, MAX_MULTI_SELECT_TABS_DESKTOP,
    MAX_MULTI_SELECT_TABS_TUI, MAX_PANES, MAX_SPLIT_DEPTH, MAX_TABS_PER_PANE, PaneGroup,
    PaneSplitAxis, SplitNode, WorkspaceSplitState, toggle_multi_select_tab,
};
#[cfg(feature = "editor")]
pub use zed_config::{
    ImportedZedDebugConfigs, ImportedZedSettings, ImportedZedThemeFamily, MAX_ZED_CONFIG_BYTES,
    MAX_ZED_DEBUG_CONFIGS, MAX_ZED_KEYBINDINGS, MAX_ZED_SNIPPETS, MAX_ZED_TAB_SIZE,
    MAX_ZED_THEME_PLAYERS, MAX_ZED_THEMES, ZedAutosave, ZedBaseKeymap, ZedCursorShape,
    ZedDebugConfig, ZedDebugRequest, ZedDockPosition, ZedFormatOnSave, ZedKeymapBinding,
    ZedLanguageOverride, ZedLayoutStyle, ZedLineHeight, ZedPlayerColor, ZedSettings,
    ZedShowWhitespaces,
    ZedSnippetCatalog, ZedSnippetEntry, ZedSoftWrap, ZedThemeAppearance, ZedThemeMode,
    ZedThemeSelection, ZedThemeVariant, import_zed_debug_jsonc, import_zed_keymap_jsonc,
    import_zed_settings_jsonc, import_zed_snippets_jsonc, import_zed_theme_jsonc,
    merge_zed_settings, preset_bindings_for_base_keymap,
};
