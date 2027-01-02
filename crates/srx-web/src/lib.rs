#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![cfg_attr(target_arch = "wasm32", deny(unsafe_code))]
#![deny(rust_2018_idioms)]

//! Origin-isolated pure-Rust web workspace shell and loopback HTTP server (`app.sharbh.dev`).

#[cfg(not(target_arch = "wasm32"))]
pub mod checkers;
#[cfg(not(target_arch = "wasm32"))]
pub mod contract;
pub mod csp;
#[cfg(not(target_arch = "wasm32"))]
pub mod daemon;
#[cfg(not(target_arch = "wasm32"))]
pub mod envelopes;
pub mod error;
#[cfg(not(target_arch = "wasm32"))]
pub mod evolution;
#[cfg(not(target_arch = "wasm32"))]
pub mod frontier;
pub mod highlight;
#[cfg(not(target_arch = "wasm32"))]
pub mod market;
#[cfg(not(target_arch = "wasm32"))]
pub mod outliner;
#[cfg(not(target_arch = "wasm32"))]
pub mod repro;
#[cfg(not(target_arch = "wasm32"))]
pub mod review;
#[cfg(not(target_arch = "wasm32"))]
pub mod roam;
#[cfg(not(target_arch = "wasm32"))]
pub mod security;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(not(target_arch = "wasm32"))]
pub mod spaces;
#[cfg(not(target_arch = "wasm32"))]
pub mod speculate;
#[cfg(not(target_arch = "wasm32"))]
pub mod twin;
#[cfg(not(target_arch = "wasm32"))]
pub mod ui;
#[cfg(not(target_arch = "wasm32"))]
pub mod viewport;
pub mod wasm_abi;
pub mod wasm_client;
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
#[cfg(not(target_arch = "wasm32"))]
pub mod workspace;

#[cfg(not(target_arch = "wasm32"))]
pub use checkers::{CheckersPageModel, render_checkers_page};
#[cfg(not(target_arch = "wasm32"))]
pub use contract::{
    ContractDetailPageModel, ContractListPageModel, render_contract_detail_page,
    render_contract_list_page,
};
pub use csp::{
    DOCUMENT_CSP, EDITOR_DOCUMENT_CSP, FORBIDDEN_WASM_RUNTIME_TOKENS, MAX_RELAY_URL_BYTES,
    STATIC_NO_JS_CSP, build_worker_csp, validate_bundle_hygiene, validate_relay_url,
};
#[cfg(not(target_arch = "wasm32"))]
pub use daemon::{
    DaemonSnapshot, MAX_PTY_WRITE_BYTES, MAX_SWARM_EVENTS, apply_daemon_learn, browser_daemon_act,
    browser_daemon_add_to_chat, browser_daemon_logs, browser_daemon_navigate, browser_daemon_open,
    browser_daemon_snapshot, call_daemon_mcp_tool, checker_lib_list, checker_lib_mutate,
    create_daemon_pair, create_daemon_run, create_daemon_schedule, create_daemon_worktree,
    decide_daemon_approval, delegated_envelope_list, delegated_envelope_revoke,
    delete_daemon_schedule, dispatch_daemon_work, draft_daemon_learn, evolution_candidate_list,
    evolution_freeze, explain_daemon_blob_target, explain_daemon_plugin,
    fetch_daemon_config_explain, fetch_daemon_host_discovery, fetch_daemon_host_usage_rollup,
    fetch_daemon_pool_status, fetch_daemon_quota_summary, fetch_daemon_usage,
    fetch_daemon_worktree_diff, fork_daemon_session, frontier_daemon_call_json,
    get_daemon_plan_item, get_daemon_settings, grant_daemon_mcp_tool, kill_daemon_session,
    kill_daemon_subagent, list_daemon_customizations, list_daemon_gates, list_daemon_graph_pages,
    list_daemon_marketplace_shards, list_daemon_pairs, list_daemon_plugin_slots,
    list_daemon_plugins, list_daemon_schedules, list_daemon_subagents, lora_adapter_list,
    message_daemon_subagent, parse_frontier_hex_16, parse_frontier_hex_32,
    patch_daemon_outliner_file, query_daemon_blob_surface, query_daemon_graph_backlinks,
    query_daemon_graph_neighbors, query_daemon_graph_status, query_daemon_mcp_grants,
    query_daemon_mcp_status, query_daemon_protocol_surface, query_daemon_snapshot,
    query_daemon_swarm_events, ratify_proposal_decide, ratify_proposal_list, read_daemon_session,
    read_daemon_session_v2, reindex_daemon_graph_path, remove_daemon_worktree, resolve_daemon_gate,
    resolve_daemon_graph_ref, revoke_daemon_mcp_tool, revoke_daemon_pair, run_daemon_graph_query,
    run_daemon_mcp_probe, run_daemon_pool_action, run_daemon_relay_probe, run_daemon_schedule_now,
    run_daemon_verify_self_test, sanitize_terminal_output, search_daemon_marketplace,
    space_daemon_approval_edit_confirm, space_daemon_create, space_daemon_dag_append,
    space_daemon_dag_sync, space_daemon_list, space_daemon_member_remove, space_daemon_role_grant,
    space_daemon_rotate_epoch, spawn_daemon_session, spawn_daemon_subagent,
    speculate_draft_discard, speculate_draft_list, speculate_draft_open, speculate_freeze,
    start_daemon_loop, stop_daemon_blob_transfer, symbol_lease_status, toggle_daemon_schedule,
    twin_teardown, update_daemon_run, update_daemon_settings, update_daemon_worktree_card,
    viewport_daemon_close, viewport_daemon_frame_pull, viewport_daemon_input_send,
    viewport_daemon_open, viewport_daemon_resume, viewport_daemon_takeover, write_daemon_session,
};
#[cfg(not(target_arch = "wasm32"))]
pub use envelopes::{EnvelopesPageModel, render_envelopes_page};
#[cfg(not(target_arch = "wasm32"))]
pub use evolution::{EvolutionPageModel, render_evolution_page};
#[cfg(not(target_arch = "wasm32"))]
pub use speculate::{SpeculatePageModel, render_speculate_page};
#[cfg(not(target_arch = "wasm32"))]
pub use twin::{TwinStatusPageModel, render_twin_status_page};

pub use error::WebError;
pub use highlight::highlight_line;
#[cfg(not(target_arch = "wasm32"))]
pub use market::{
    DEFAULT_MARKET_LIMIT, HUB_CACHE_SUBDIR, HUB_SHARDS_SUBDIR, MAX_MARKET_LIMIT,
    MAX_MARKET_QUERY_BYTES, MAX_MARKET_ROOT_BYTES, MAX_MARKET_SHARD_JSON_BYTES, MarketCatalogPage,
    MarketCatalogRow, MarketQuery, MarketShardInfo, browse_state_dir_marketplace,
    catalog_page_from_rpc, filter_verified_display_shard,
    load_verified_hub_snapshot_from_state_dir, sanitize_catalog_text, search_verified_snapshot,
    validate_market_query, validate_shard_id,
};
#[cfg(not(target_arch = "wasm32"))]
pub use review::{
    ReviewDetailPageModel, ReviewQueueListItem, ReviewQueuePageModel, escape_review_html,
    render_review_detail_page, render_review_queue_page, review_detail_notice,
};
#[cfg(not(target_arch = "wasm32"))]
pub use security::{
    MAX_AUDIT_EVENTS, MAX_DECIDED_APPROVAL_REQUESTS, MAX_PAIRING_PER_IP, MAX_PAIRING_TTL_NS,
    MAX_PENDING_EDIT_SLOTS, MAX_REVIEW_CSRF_TOKENS, MAX_SLUG_ENTRIES, PENDING_EDIT_TTL_NS,
    PendingApprovalEdit, PendingEditStore, REVIEW_CSRF_TTL_NS, REVIEW_SESSION_COOKIE_NAME,
    WebAuditEvent, WebAuthState, WebSecurityConfig, WebSession, WebSessionKey, WebSessionSummary,
    build_session_set_cookie_header, compute_sas_code, document_headers, editor_document_headers,
    extract_session_cookie, is_loopback_bind, mint_signed_ticket, pairing_ticket_signing_bytes,
    parse_ui_density, review_session_uuid, system_now_ns, theme_family_slug, validate_config,
    validate_morph_profile, validate_theme_slug, worker_headers,
};
#[cfg(not(target_arch = "wasm32"))]
pub use server::WebServer;
#[cfg(not(target_arch = "wasm32"))]
pub use spaces::{SpacesSupervisionViewModel, render_spaces_page};
#[cfg(not(target_arch = "wasm32"))]
pub use ui::{
    EditorWorkbenchView, PolicyProbeInput, TRINITY_FAMILIES, TvWallboardView, WorkbenchPageModel,
    WorkspaceView, build_app_css, build_icons_sprite_svg, build_theme_css, parse_theme_css_route,
    render_editor_island_page, render_editor_workbench_page, render_file_icon_use, render_icon_use,
    render_marketplace_page, render_marketplace_page_for_tap, render_optical_frontier_card_html,
    render_plugin_catalog_html, render_posture_badges_html, render_protocol_events_card_html,
    render_proximity_disclosure_card_html, render_ptc_trace_card_html,
    render_ptc_trace_card_html_with_controls, render_sandboxed_plugin_iframe_html,
    render_tv_plugin_approval_chip_html, render_tv_protocol_badge_html, render_tv_wallboard,
    render_tv_wallboard_with_ptc_trace, render_web_canvas_zone0_banner, render_workspace_page,
    render_workspace_page_for_view, render_workspace_page_with_protocols,
    render_workspace_page_with_ptc_trace, render_workspace_workbench_page,
    resolve_web_chrome_policy, theme_css_href,
};
#[cfg(not(target_arch = "wasm32"))]
pub use viewport::{
    BrowserTakeoverViewModel, decode_qoi_rgba, encode_rgba_png, render_browser_takeover_page,
    render_viewport_frame_png,
};
pub use wasm_abi::{
    MAX_WASM_IO_BYTES, RC_EDIT_FAILED, RC_INVALID_UTF8, RC_NO_CHANGE, RC_OK, RC_OUT_OF_RANGE,
    RC_POISONED, RC_REGEX_ERROR, RC_SERIALIZE_ERROR, RC_TOO_LARGE, RC_UNINIT,
    STATUS_DISTRACTION_FREE, STATUS_ISLAND_DIRTY, STATUS_ISLAND_INIT, STATUS_LARGE_FILE_MODE,
    STATUS_RUNTIME_INIT, WEB_EDITOR_ABI_VERSION, srx_web_editor_abi_version,
    srx_web_editor_find_regex, srx_web_editor_in_len, srx_web_editor_in_prepare,
    srx_web_editor_in_ptr, srx_web_editor_init_runtime, srx_web_editor_insert,
    srx_web_editor_last_count, srx_web_editor_open, srx_web_editor_out_len, srx_web_editor_out_ptr,
    srx_web_editor_parse_goto, srx_web_editor_read_text, srx_web_editor_redo,
    srx_web_editor_replace_regex_all, srx_web_editor_reset, srx_web_editor_soft_redo,
    srx_web_editor_soft_undo, srx_web_editor_status_flags, srx_web_editor_toggle_bookmark,
    srx_web_editor_undo, srx_web_outliner_apply_edit, srx_web_outliner_parse,
    srx_web_outliner_render_spans, wasm_abi_read_output, wasm_abi_write_input,
};
pub use wasm_client::{
    Canvas2dDrawOp, GLYPH_FLAG_BOLD, GLYPH_FLAG_ITALIC, GLYPH_FLAG_UNDERLINE,
    GLYPH_INSTANCE_STRIDE_BYTES, GlyphCell, GlyphGrid, MAX_GLYPH_GRID_COLS, MAX_GLYPH_GRID_ROWS,
    MAX_WEB_BUNDLE_GZIP_BYTES, MAX_WEBTRANSPORT_CERT_DAYS, TARGET_WEB_BUNDLE_GZIP_BYTES,
    WEB_MAX_EDITABLE_BYTES, WebClientRuntime, WebEditorIsland, WebEndpointTarget, WebTransportKind,
    validate_web_endpoint,
};
#[cfg(not(target_arch = "wasm32"))]
pub use workspace::{
    DiffLineKind, MAX_DIFF_LINES, MAX_DIR_ENTRIES, MAX_MEDIA_BLOB_BYTES, MAX_PLAN_ITEMS,
    MAX_PREVIEW_BYTES, MAX_SEARCH_FILES, MAX_SEARCH_MATCHES, MAX_SEARCH_QUERY_LEN, PlanItemSummary,
    WorkspaceDiffLine, WorkspaceDiffView, WorkspaceEntry, WorkspaceFileView, WorkspaceMediaBlob,
    WorkspacePlanBoard, WorkspaceSearchHit, diff_workspace_files, is_sensitive_path,
    list_workspace_dir, load_plan_board, read_workspace_file, read_workspace_media_blob,
    resolve_confined_workspace_path, search_workspace_files, search_workspace_files_scoped,
};
