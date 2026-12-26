#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![cfg_attr(target_arch = "wasm32", deny(unsafe_code))]
#![deny(rust_2018_idioms)]

//! Origin-isolated pure-Rust web workspace shell and loopback HTTP server (`app.sharbh.dev`).

pub mod csp;
#[cfg(not(target_arch = "wasm32"))]
pub mod daemon;
pub mod error;
pub mod highlight;
#[cfg(not(target_arch = "wasm32"))]
pub mod market;
#[cfg(not(target_arch = "wasm32"))]
pub mod outliner;
#[cfg(not(target_arch = "wasm32"))]
pub mod security;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(not(target_arch = "wasm32"))]
pub mod ui;
pub mod wasm_abi;
pub mod wasm_client;
#[cfg(not(target_arch = "wasm32"))]
pub mod workspace;

pub use csp::{
    DOCUMENT_CSP, EDITOR_DOCUMENT_CSP, FORBIDDEN_WASM_RUNTIME_TOKENS, MAX_RELAY_URL_BYTES,
    STATIC_NO_JS_CSP, build_worker_csp, validate_bundle_hygiene, validate_relay_url,
};
#[cfg(not(target_arch = "wasm32"))]
pub use daemon::{
    DaemonSnapshot, MAX_PTY_WRITE_BYTES, MAX_SWARM_EVENTS, apply_daemon_learn, browser_daemon_act,
    browser_daemon_add_to_chat, browser_daemon_logs, browser_daemon_navigate, browser_daemon_open,
    browser_daemon_snapshot, call_daemon_mcp_tool, create_daemon_pair, create_daemon_run,
    create_daemon_schedule, create_daemon_worktree, decide_daemon_approval, delete_daemon_schedule,
    dispatch_daemon_work, draft_daemon_learn, explain_daemon_blob_target, explain_daemon_plugin,
    fetch_daemon_pool_status, fetch_daemon_quota_summary, fetch_daemon_usage,
    fetch_daemon_worktree_diff, fork_daemon_session, get_daemon_plan_item, get_daemon_settings,
    grant_daemon_mcp_tool, kill_daemon_session, kill_daemon_subagent, list_daemon_customizations,
    list_daemon_gates, list_daemon_graph_pages, list_daemon_marketplace_shards, list_daemon_pairs,
    list_daemon_plugin_slots, list_daemon_plugins, list_daemon_schedules, list_daemon_subagents,
    message_daemon_subagent, patch_daemon_outliner_file, query_daemon_blob_surface,
    query_daemon_graph_backlinks, query_daemon_graph_neighbors, query_daemon_graph_status,
    query_daemon_mcp_grants, query_daemon_mcp_status, query_daemon_snapshot,
    query_daemon_swarm_events, read_daemon_session, reindex_daemon_graph_path,
    remove_daemon_worktree, resolve_daemon_gate, resolve_daemon_graph_ref, revoke_daemon_mcp_tool,
    revoke_daemon_pair, run_daemon_graph_query, run_daemon_mcp_probe, run_daemon_pool_action,
    run_daemon_relay_probe, run_daemon_schedule_now, run_daemon_verify_self_test,
    sanitize_terminal_output, search_daemon_marketplace, spawn_daemon_session,
    spawn_daemon_subagent, start_daemon_loop, stop_daemon_blob_transfer, toggle_daemon_schedule,
    update_daemon_run, update_daemon_settings, update_daemon_worktree_card, write_daemon_session,
};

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
pub use security::{
    MAX_AUDIT_EVENTS, MAX_PAIRING_PER_IP, MAX_PAIRING_TTL_NS, MAX_SLUG_ENTRIES, WebAuditEvent,
    WebAuthState, WebSecurityConfig, WebSession, WebSessionKey, WebSessionSummary,
    compute_sas_code, document_headers, editor_document_headers, is_loopback_bind,
    mint_signed_ticket, pairing_ticket_signing_bytes, parse_ui_density, system_now_ns,
    theme_family_slug, validate_config, validate_morph_profile, validate_theme_slug,
    worker_headers,
};
#[cfg(not(target_arch = "wasm32"))]
pub use server::WebServer;
#[cfg(not(target_arch = "wasm32"))]
pub use ui::{
    PolicyProbeInput, TRINITY_FAMILIES, TvWallboardView, WorkspaceView, build_app_css,
    build_icons_sprite_svg, build_theme_css, parse_theme_css_route, render_editor_island_page,
    render_file_icon_use, render_icon_use, render_marketplace_page,
    render_marketplace_page_for_tap, render_plugin_catalog_html, render_posture_badges_html,
    render_ptc_trace_card_html, render_ptc_trace_card_html_with_controls,
    render_sandboxed_plugin_iframe_html,
    render_tv_plugin_approval_chip_html, render_tv_wallboard, render_tv_wallboard_with_ptc_trace,
    render_workspace_page, render_workspace_page_for_view, render_workspace_page_with_ptc_trace,
    theme_css_href,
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
