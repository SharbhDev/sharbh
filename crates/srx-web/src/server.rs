//! Pure-Rust HTTP/1.1 loopback server implementing `specs/surfaces.md` §6.8 (`VER-SURF-67`).

use crate::daemon::{
    DaemonSnapshot, MAX_PTY_WRITE_BYTES, MAX_SWARM_EVENTS, add_daemon_diff_comment,
    add_daemon_identity_device, apply_daemon_learn, approve_daemon_pair, approve_daemon_plugin,
    archive_daemon_thread, auth_daemon_provider, bind_daemon_identity_federation,
    blame_daemon_delta, browser_daemon_act, browser_daemon_add_to_chat, browser_daemon_logs,
    browser_daemon_navigate, browser_daemon_open, browser_daemon_snapshot, call_daemon_mcp_tool,
    cancel_daemon_chat_inbox, check_daemon_mailbox, comment_daemon_delta, commit_daemon_worktree,
    compact_daemon_chat, create_daemon_chat_session, create_daemon_gate, create_daemon_pair,
    create_daemon_run, create_daemon_schedule, create_daemon_task, create_daemon_thread,
    create_daemon_thread_checkpoint, create_daemon_worktree, decide_daemon_approval,
    delete_daemon_chat, delete_daemon_schedule, disable_daemon_plugin, disable_daemon_proximity,
    dispatch_daemon_mesh_intent, dispatch_daemon_work, draft_daemon_learn,
    draft_daemon_worktree_pr, enable_daemon_plugin, enable_daemon_proximity,
    explain_daemon_blob_target, explain_daemon_plugin, export_daemon_chat,
    fetch_daemon_collab_cursors, fetch_daemon_delta_snapshot, fetch_daemon_pool_status,
    fetch_daemon_quota_summary, fetch_daemon_usage, fetch_daemon_worktree_diff,
    finish_daemon_worker, fork_daemon_delta_worktree, fork_daemon_session, get_daemon_chat_session,
    get_daemon_plan_item, get_daemon_settings, get_daemon_tasks_summary, get_daemon_webview_health,
    grant_daemon_mcp_tool, handoff_daemon_thread, import_daemon_chat, interrupt_daemon_chat,
    invoke_daemon_plugin_slot_action, invoke_daemon_ptc_read_span, invoke_daemon_ptc_resume,
    invoke_daemon_ptc_rollback, invoke_daemon_ptc_status, kill_daemon_session,
    kill_daemon_subagent, link_daemon_identity_tv, list_daemon_chat_sessions_with_archived,
    list_daemon_customizations, list_daemon_diff_comments, list_daemon_gates,
    list_daemon_identity_devices, list_daemon_identity_federation, list_daemon_identity_profiles,
    list_daemon_machines, list_daemon_marketplace_shards, list_daemon_pairs,
    list_daemon_plan_items, list_daemon_plugin_slots, list_daemon_plugins, list_daemon_schedules,
    list_daemon_subagents, list_daemon_tasks, list_daemon_thread_checkpoints,
    list_daemon_thread_queue, list_daemon_threads, manage_daemon_machine, message_daemon_subagent,
    move_daemon_chat, mutate_daemon_plan, parse_identity_surface_kind, push_daemon_thread_queue,
    push_daemon_worktree, query_daemon_blob_surface, query_daemon_identity_status,
    query_daemon_mcp_grants, query_daemon_mcp_status, query_daemon_mesh_banner,
    query_daemon_proximity_view, query_daemon_snapshot, query_daemon_swarm_events,
    read_daemon_session, record_daemon_delta_op, remove_daemon_plugin, remove_daemon_worktree,
    resolve_daemon_diff_comment, resolve_daemon_gate, restart_daemon_webview, revert_daemon_chat,
    revert_daemon_thread_checkpoint, revoke_daemon_identity_device,
    revoke_daemon_identity_federation, revoke_daemon_mcp_tool, revoke_daemon_pair,
    revoke_daemon_plugin, rewind_daemon_delta, run_daemon_mcp_probe, run_daemon_pool_action,
    run_daemon_relay_probe, run_daemon_schedule_now, run_daemon_verify_self_test,
    sanitize_terminal_output, search_daemon_marketplace, send_daemon_chat_prompt,
    send_daemon_mailbox, share_daemon_delta, spawn_daemon_session, spawn_daemon_subagent,
    start_daemon_loop, start_daemon_worker, stat_daemon_media_range, stop_daemon_blob_transfer,
    stream_daemon_swarm_events, switch_daemon_delta_worktree, switch_daemon_thread_model,
    sync_daemon_pins, toggle_daemon_schedule, update_daemon_chat_session, update_daemon_run,
    update_daemon_settings, update_daemon_task, update_daemon_worktree_card,
    validate_blob_filter_name, validate_identity_hex_64, validate_identity_label,
    validate_mesh_intent, voice_daemon_session, write_daemon_session,
};
use crate::error::WebError;
use crate::market::{
    DEFAULT_MARKET_LIMIT, MarketQuery, browse_state_dir_marketplace, catalog_page_from_rpc,
    load_verified_hub_snapshot_from_state_dir, sanitize_catalog_text, validate_market_query,
};
use crate::security::{
    WebAuthState, WebSecurityConfig, WebSessionSummary, document_headers, editor_document_headers,
    is_loopback_bind, parse_ui_density, system_now_ns, validate_config, worker_headers,
};
use crate::ui::{
    DeltaWebSummary, PolicyProbeInput, TvWallboardView, WorkspaceView, build_app_css,
    build_icons_sprite_svg, build_theme_css, parse_theme_css_route, render_delta_thread_page,
    render_error_page, render_marketplace_page_for_tap, render_pairing_page,
    render_plugin_catalog_html, render_sandboxed_plugin_iframe_html, render_slug_page,
    render_tv_wallboard, render_workspace_page_for_view,
};
use crate::workspace::{
    WorkspaceDiffView, WorkspaceEntry, WorkspacePlanBoard, WorkspaceSearchHit,
    diff_workspace_files, is_bidi_override, list_workspace_dir, load_plan_board,
    open_regular_nofollow, read_workspace_file, read_workspace_media_blob,
    search_workspace_files_scoped,
};
use serde::Deserialize;
use serde_json::json;
use srx_kit::tv::{TV_OVERSCAN_PERCENT, TvFocusProfile, TvSanitizedView};
use srx_kit::{MeshBannerState, MeshUiIntent, ProximitySurfaceView};
use srx_policy::{
    CedarPolicyEngine, LinearSecretMatcher, PolicyContext, PolicyDecision, PolicyEngine,
    PolicyRequest, SecretMatcher,
};
use srx_proto::{
    ActionRisk, AgentMode, AntigravitySettingsUpdateReq, ApprovalDecideReq, AutonomyMode,
    BrowserActReq, BrowserAddToChatReq, BrowserLogsReq, BrowserNavigateReq, BrowserOpenReq,
    BrowserSnapshotReq, ChatCompactReq, ChatInboxCancelReq, ChatPromptReq, ChatRevertReq,
    ChatSessionCreateReq, ChatSessionExportResp, ChatSessionIdReq, ChatSessionMoveReq,
    ChatSessionUpdateReq, DiffCommentAddReq, DiffCommentListReq, DiffCommentResolveReq, EgressTier,
    GateCreateReq, GateResolveReq, InboxDeliveryMode, LearnApplyReq, LearnDraftReq, LoopConfigDto,
    LoopStartRequest, MachineManageReq, MailboxCheckReq, MailboxSendReq, McpCallReq, McpGrantReq,
    McpGrantsListReq, McpProbeReq, McpRevokeReq, PairApproveReq, PairCreateReq, PairRevokeReq,
    PairingTicket, PeerRole, PinSyncAction, PinSyncReq, PlanMutationOp, RevertPhaseDto,
    RunCreateReq, RunUpdateReq, SandboxTier, ScheduleCreateReq, ScheduleIdReq, ScheduleToggleReq,
    SessionForkReq, SessionId, SessionKillReq, SessionReadReq, SessionReadResp, SessionSpawnReq,
    SessionWriteReq, SubagentKillReq, SubagentMessageReq, SubagentSpawnReq, SurfaceKind,
    SwarmEventSubscribeRequest, TaskCreateReq, TaskUpdateReq, ThreadArchiveReq,
    ThreadCheckpointCreateReq, ThreadCheckpointListReq, ThreadCheckpointRevertReq, ThreadCreateReq,
    ThreadEnvMode, ThreadHandoffReq, ThreadQueueListReq, ThreadQueuePushReq, ThreadSwitchModelReq,
    TrustRank, WorkDispatchManifest, WorkDispatchRequest, WorkTaskSpec, WorkerDoneReq,
    WorkerStartReq, WorktreeCardState, WorktreeCardUpdateReq, WorktreeCommitReq, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq, WorktreePushReq, WorktreeRemoveReq,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum accepted HTTP request body size (`64 KiB`).
pub const MAX_BODY_BYTES: usize = 65_536;
/// Maximum accepted HTTP header block size (`32 KiB`).
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Maximum accepted HTTP header line count.
pub const MAX_HEADER_LINES: usize = 64;
/// Maximum concurrent worker threads spawned by `serve_forever`.
pub const MAX_CONCURRENT_WEB_CONNS: usize = 64;
/// Maximum concurrent authenticated SSE streams held open by `WebServer`.
pub const MAX_CONCURRENT_WEB_SSE: usize = 16;
/// Maximum size of a single static asset read from `root_dir` (`16 MiB`).
const MAX_STATIC_ASSET_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum size of a workspace IDE config file read by `/api/v1/ide/import-vscode` (`256 KiB`).
const MAX_IDE_IMPORT_FILE_BYTES: u64 = 256 * 1024;
/// Maximum accepted body size for `/api/v1/daemon/proximity/{enable,disable}` (`4 KiB`).
const MAX_PROXIMITY_MUTATE_BODY_BYTES: usize = 4 * 1024;
/// Maximum accepted body size for `/api/v1/daemon/blobs/{stop,explain}` (`4 KiB`).
const MAX_BLOB_ACTION_BODY_BYTES: usize = 4 * 1024;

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

fn is_confined_regular_file(root: &Path, segments: &[&str]) -> bool {
    if segments.is_empty() || !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
        return false;
    }
    let mut cursor = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cursor.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cursor) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        let is_last = idx + 1 == segments.len();
        if is_last {
            if !meta.file_type().is_file() {
                return false;
            }
        } else if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

fn read_confined_workspace_utf8(
    root: &Path,
    segments: &[&str],
    max_bytes: u64,
) -> Result<Option<String>, WebError> {
    if segments.is_empty() || !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
        return Ok(None);
    }
    let mut cursor = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cursor.push(seg);
        let meta = match fs::symlink_metadata(&cursor) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(WebError::BadRequest(format!(
                    "Failed inspecting IDE config path: {e}"
                )));
            }
        };
        let is_last = idx + 1 == segments.len();
        if is_last {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(WebError::BadRequest(
                    "Refusing symlink or non-regular IDE config file.".to_owned(),
                ));
            }
        } else if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(WebError::BadRequest(
                "Refusing symlink or non-directory IDE config path.".to_owned(),
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(&cursor)
        .map_err(|e| WebError::BadRequest(format!("Failed opening IDE config file: {e}")))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| WebError::BadRequest(format!("Failed stating IDE config file: {e}")))?;
    if !opened_meta.file_type().is_file() {
        return Err(WebError::BadRequest(
            "Refusing symlink or non-regular IDE config file.".to_owned(),
        ));
    }
    if opened_meta.len() > max_bytes {
        return Err(WebError::BadRequest(format!(
            "IDE config file exceeds {max_bytes} byte limit."
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| WebError::BadRequest(format!("Failed reading IDE config file: {e}")))?;
    if (buf.len() as u64) > max_bytes {
        return Err(WebError::BadRequest(format!(
            "IDE config file exceeds {max_bytes} byte limit."
        )));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| WebError::BadRequest(format!("IDE config file is not valid UTF-8: {e}")))
}

struct SseSlotGuard(Arc<AtomicUsize>);

impl SseSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        while current < MAX_CONCURRENT_WEB_SSE {
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(next) => current = next,
            }
        }
        None
    }
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ConnSlotGuard(Arc<AtomicUsize>);

impl ConnSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        while current < MAX_CONCURRENT_WEB_CONNS {
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(next) => current = next,
            }
        }
        None
    }
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Origin-isolated HTTP/1.1 server for `srx web serve`.
pub struct WebServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    cfg: Arc<WebSecurityConfig>,
    auth: Arc<Mutex<WebAuthState>>,
    active_conns: Arc<AtomicUsize>,
    active_sse: Arc<AtomicUsize>,
    app_css: Arc<Vec<u8>>,
    icons_sprite: Arc<Vec<u8>>,
}

impl WebServer {
    /// Validates `cfg` fail-closed and binds the HTTP listener.
    pub fn bind(cfg: WebSecurityConfig) -> Result<Self, WebError> {
        validate_config(&cfg)?;
        let listener = TcpListener::bind(&cfg.bind)?;
        let local_addr = listener.local_addr()?;
        let mut auth = WebAuthState::new();
        if is_loopback_bind(&cfg.bind)
            && let Some(path) = cfg.surface_config_path.as_deref()
            && let Ok(text) = fs::read_to_string(path)
        {
            let surf = srx_kit::read_user_global_surface_config_from_text(&text);
            let density = surf.density.unwrap_or(srx_proto::UiDensity::Normal);
            let morph = match surf.profile {
                Some(srx_kit::SurfaceProfilePref::Fixed(p)) => p.short_code().to_ascii_lowercase(),
                Some(srx_kit::SurfaceProfilePref::Auto) | None => "auto".to_owned(),
            };
            auth.seed_surface_defaults(density, morph);
        }
        Ok(Self {
            listener,
            local_addr,
            cfg: Arc::new(cfg),
            auth: Arc::new(Mutex::new(auth)),
            active_conns: Arc::new(AtomicUsize::new(0)),
            active_sse: Arc::new(AtomicUsize::new(0)),
            app_css: Arc::new(build_app_css().into_bytes()),
            icons_sprite: Arc::new(build_icons_sprite_svg().into_bytes()),
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves a single accepted HTTP connection synchronously.
    pub fn serve_once(&self) -> Result<(), WebError> {
        let (stream, peer) = self.listener.accept()?;
        handle_connection(
            stream,
            peer,
            &self.cfg,
            &self.auth,
            &self.active_sse,
            &self.app_css,
            &self.icons_sprite,
        );
        Ok(())
    }

    /// Serves incoming connections until terminated, enforcing `MAX_CONCURRENT_WEB_CONNS`.
    pub fn serve_forever(&self) -> Result<(), WebError> {
        for incoming in self.listener.incoming() {
            match incoming {
                Ok(mut stream) => {
                    let Some(guard) = ConnSlotGuard::try_acquire(&self.active_conns) else {
                        let resp = HttpResponse::json(
                            503,
                            json!({
                                "error_code": "SRX-WEB-OVERLOADED",
                                "message": "Too many concurrent connections.",
                            }),
                        );
                        let _ = write_response(&mut stream, &resp);
                        continue;
                    };
                    let peer = stream
                        .peer_addr()
                        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
                    let cfg = Arc::clone(&self.cfg);
                    let auth = Arc::clone(&self.auth);
                    let active_sse = Arc::clone(&self.active_sse);
                    let app_css = Arc::clone(&self.app_css);
                    let icons_sprite = Arc::clone(&self.icons_sprite);
                    let _ = thread::spawn(move || {
                        let _guard = guard;
                        handle_connection(
                            stream,
                            peer,
                            &cfg,
                            &auth,
                            &active_sse,
                            &app_css,
                            &icons_sprite,
                        );
                    });
                }
                Err(e) => return Err(WebError::Io(e)),
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn html(status: u16, body: String) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/html; charset=utf-8",
            headers: document_headers(),
            body: body.into_bytes(),
        }
    }

    fn json(status: u16, val: serde_json::Value) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            headers: vec![
                ("X-Content-Type-Options", "nosniff".to_owned()),
                ("Cache-Control", "no-store".to_owned()),
                ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
            ],
            body: val.to_string().into_bytes(),
        }
    }

    fn err_json(err: &WebError) -> Self {
        Self::json(
            err.http_status(),
            json!({
                "error_code": err.code(),
                "message": err.to_string(),
            }),
        )
    }

    fn err_html(egress: EgressTier, err: &WebError) -> Self {
        Self::html(
            err.http_status(),
            render_error_page(egress, err.code(), &err.to_string()),
        )
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    active_sse: &Arc<AtomicUsize>,
    app_css: &[u8],
    icons_sprite: &[u8],
) {
    let Ok(mut write_stream) = stream.try_clone() else {
        return;
    };
    let _ = write_stream.set_write_timeout(Some(Duration::from_secs(10)));
    let resp = match read_request(stream) {
        Ok(req) if req.method == "GET" && req.path == "/api/v1/daemon/events/sse" => {
            handle_sse_connection(&req, &mut write_stream, cfg, auth, active_sse);
            return;
        }
        Ok(req) => dispatch(&req, peer, cfg, auth, app_css, icons_sprite),
        Err(err) => HttpResponse::err_json(&err),
    };
    let _ = write_response(&mut write_stream, &resp);
}

fn build_web_sse_snapshot(cfg: &WebSecurityConfig, state_dir: &Path) -> serde_json::Value {
    let daemon = load_daemon(cfg);
    let plan_items = list_daemon_plan_items(state_dir)
        .map(|r| r.items)
        .unwrap_or_default();
    let raw_mermaid = load_plan(cfg).render_mermaid_source();
    let plan_mermaid = LinearSecretMatcher::new().redact(&raw_mermaid).0;
    json!({
        "daemon": daemon,
        "plan_items": plan_items,
        "plan_mermaid": plan_mermaid,
    })
}

fn write_sse_frame(stream: &mut TcpStream, event: &str, data: &str) -> std::io::Result<()> {
    let safe_event: String = event.chars().filter(|c| !c.is_control()).collect();
    let mut frame = format!("event: {safe_event}\n");
    for line in data.replace('\r', "").split('\n') {
        frame.push_str("data: ");
        frame.push_str(line);
        frame.push('\n');
    }
    frame.push('\n');
    stream.write_all(frame.as_bytes())?;
    stream.flush()
}

fn handle_sse_connection(
    req: &HttpRequest,
    stream: &mut TcpStream,
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    active_sse: &Arc<AtomicUsize>,
) {
    let now_ns = system_now_ns();
    let Some(token) = bearer_token(&req.headers) else {
        let _ = write_response(
            stream,
            &HttpResponse::err_json(&WebError::Unauthorized(
                "Missing Bearer session token.".to_owned(),
            )),
        );
        return;
    };
    let Some(session) = auth
        .lock()
        .ok()
        .and_then(|mut a| a.get_session(token, now_ns))
    else {
        let _ = write_response(
            stream,
            &HttpResponse::err_json(&WebError::Unauthorized(
                "Invalid or revoked session token.".to_owned(),
            )),
        );
        return;
    };
    let Some(_sse_guard) = SseSlotGuard::try_acquire(active_sse) else {
        let _ = write_response(
            stream,
            &HttpResponse::json(
                503,
                json!({
                    "error_code": "SRX-WEB-OVERLOADED",
                    "message": "Too many concurrent SSE streams.",
                }),
            ),
        );
        return;
    };
    let Some(state_dir) = cfg.state_dir.as_deref() else {
        let _ = write_response(
            stream,
            &HttpResponse::err_json(&WebError::BadRequest(
                "No --state-dir configured.".to_owned(),
            )),
        );
        return;
    };
    let max_events = match req.query.get("max_events") {
        Some(raw) => match raw.parse::<u32>() {
            Ok(n) if n <= MAX_SWARM_EVENTS as u32 => n,
            _ => {
                let _ = write_response(
                    stream,
                    &HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid max_events: must be 0..={MAX_SWARM_EVENTS}."
                    ))),
                );
                return;
            }
        },
        None => 0,
    };
    let run_id = match req.query.get("run_id") {
        Some(raw) => {
            if raw.len() != 32 {
                let _ = write_response(
                    stream,
                    &HttpResponse::err_json(&WebError::BadRequest(
                        "Invalid run_id: expected 32 hex characters.".to_owned(),
                    )),
                );
                return;
            }
            let mut id = [0u8; 16];
            let bytes = raw.as_bytes();
            for i in 0..16 {
                let (Some(hi), Some(lo)) = (hex_val(bytes[i * 2]), hex_val(bytes[i * 2 + 1]))
                else {
                    let _ = write_response(
                        stream,
                        &HttpResponse::err_json(&WebError::BadRequest(
                            "Invalid run_id: expected 32 hex characters.".to_owned(),
                        )),
                    );
                    return;
                };
                id[i] = (hi << 4) | lo;
            }
            Some(id)
        }
        None => None,
    };
    record_audit(
        auth,
        now_ns,
        "daemon_sse",
        &session.role,
        "/api/v1/daemon/events/sse",
        "OK",
    );

    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache, no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Accel-Buffering: no\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'\r\nConnection: keep-alive\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let initial = build_web_sse_snapshot(cfg, state_dir);
    if write_sse_frame(stream, "snapshot", &initial.to_string()).is_err() {
        return;
    }

    let sub_req = SwarmEventSubscribeRequest { run_id, max_events };
    let mut max_seq = 0u64;
    let mut delivered = 0u32;
    let mut idle_ticks = 0u32;
    let mut last_auth_check = Instant::now();
    let _ = stream_daemon_swarm_events(state_dir, &sub_req, Duration::from_millis(250), |ev_opt| {
        if last_auth_check.elapsed() >= Duration::from_secs(15) {
            last_auth_check = Instant::now();
            let still_valid = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, system_now_ns()))
                .is_some();
            if !still_valid {
                return false;
            }
        }
        match ev_opt {
            Some(ev) => {
                idle_ticks = 0;
                if ev.seq > 0 && ev.seq <= max_seq {
                    return true;
                }
                max_seq = max_seq.max(ev.seq);
                let is_plan = ev.kind.starts_with("plan_");
                let Ok(json_ev) = serde_json::to_string(&ev) else {
                    return true;
                };
                if write_sse_frame(stream, "swarm", &json_ev).is_err() {
                    return false;
                }
                if is_plan {
                    let snap = build_web_sse_snapshot(cfg, state_dir);
                    if write_sse_frame(stream, "snapshot", &snap.to_string()).is_err() {
                        return false;
                    }
                }
                delivered = delivered.saturating_add(1);
                !(max_events > 0 && delivered >= max_events)
            }
            None => {
                idle_ticks = idle_ticks.saturating_add(1);
                if max_events > 0 && idle_ticks >= 4 {
                    return false;
                }
                if idle_ticks.is_multiple_of(60) {
                    let still_valid = auth
                        .lock()
                        .ok()
                        .and_then(|mut a| a.get_session(token, system_now_ns()))
                        .is_some();
                    if !still_valid {
                        return false;
                    }
                    if write_sse_frame(stream, "heartbeat", "{}").is_err() {
                        return false;
                    }
                }
                true
            }
        }
    });
}

fn read_request(mut stream: TcpStream) -> Result<HttpRequest, WebError> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                return Err(WebError::PayloadTooLarge(
                    "HTTP headers exceed 32 KiB limit.".to_owned(),
                ));
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(WebError::PayloadTooLarge(
                "HTTP headers exceed 32 KiB limit.".to_owned(),
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(WebError::BadRequest(
                "Empty or truncated headers.".to_owned(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| WebError::BadRequest("HTTP headers are not valid UTF-8.".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| WebError::BadRequest("Missing HTTP request line.".to_owned()))?;
    if req_line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(WebError::BadRequest(
            "Control byte in HTTP request line.".to_owned(),
        ));
    }
    let mut parts = req_line.split(' ');
    let (Some(method_raw), Some(raw_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(WebError::BadRequest(
            "Malformed HTTP request line.".to_owned(),
        ));
    };
    if method_raw.is_empty()
        || !raw_target.starts_with('/')
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(WebError::BadRequest(
            "Invalid HTTP method, target, or version.".to_owned(),
        ));
    }
    let method = method_raw.to_owned();
    let (path_str, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let path = path_str.to_owned();
    let query = parse_form(query_str.as_bytes());

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    let mut content_len = 0usize;
    let mut seen_content_length = false;
    for line in lines {
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return Err(WebError::PayloadTooLarge(
                "HTTP header line count exceeds limit.".to_owned(),
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(WebError::BadRequest(
                "Malformed HTTP header line.".to_owned(),
            ));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key.is_empty()
            || key.bytes().any(|b| b <= 0x20 || b == 0x7F)
            || val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(WebError::BadRequest(
                "Invalid HTTP header name or value.".to_owned(),
            ));
        }
        if key == "transfer-encoding" {
            return Err(WebError::BadRequest(
                "Transfer-Encoding is not supported.".to_owned(),
            ));
        }
        if matches!(
            key.as_str(),
            "host" | "origin" | "sec-fetch-site" | "referer" | "authorization"
        ) && headers.contains_key(&key)
        {
            return Err(WebError::BadRequest(format!(
                "Duplicate '{key}' header rejected."
            )));
        }
        if key == "content-length" {
            if seen_content_length {
                return Err(WebError::BadRequest(
                    "Duplicate Content-Length header.".to_owned(),
                ));
            }
            seen_content_length = true;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(WebError::BadRequest("Invalid Content-Length.".to_owned()));
            }
            content_len = val
                .parse::<usize>()
                .map_err(|_| WebError::BadRequest("Invalid Content-Length.".to_owned()))?;
            if content_len > MAX_BODY_BYTES {
                return Err(WebError::PayloadTooLarge(
                    "Request body exceeds 64 KiB limit.".to_owned(),
                ));
            }
        }
        headers.insert(key, val.to_owned());
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(WebError::BadRequest(
                "Truncated HTTP request body.".to_owned(),
            ));
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_BODY_BYTES {
            return Err(WebError::PayloadTooLarge(
                "Request body exceeds 64 KiB limit.".to_owned(),
            ));
        }
    }
    body.truncate(content_len);

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn check_same_origin_post(headers: &BTreeMap<String, String>) -> Result<(), WebError> {
    if let Some(fetch_site) = headers.get("sec-fetch-site")
        && !fetch_site.eq_ignore_ascii_case("same-origin")
        && !fetch_site.eq_ignore_ascii_case("none")
    {
        return Err(WebError::Forbidden(
            "Cross-site POST rejected (Sec-Fetch-Site).".to_owned(),
        ));
    }
    if let Some(origin) = headers.get("origin") {
        if origin.eq_ignore_ascii_case("null") {
            let same_origin_fetch = headers
                .get("sec-fetch-site")
                .is_some_and(|v| v.eq_ignore_ascii_case("same-origin"));
            return if same_origin_fetch {
                Ok(())
            } else {
                Err(WebError::Forbidden(
                    "Origin: null POST requires Sec-Fetch-Site: same-origin.".to_owned(),
                ))
            };
        }
        let Some(host) = headers.get("host").map(String::as_str) else {
            return Err(WebError::Forbidden(
                "POST with Origin requires Host header.".to_owned(),
            ));
        };
        if origin
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'?' | b'#'))
        {
            return Err(WebError::Forbidden(
                "Malformed Origin header on POST.".to_owned(),
            ));
        }
        let authority = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .ok_or_else(|| WebError::Forbidden("Unsupported Origin scheme on POST.".to_owned()))?;
        if !authority.eq_ignore_ascii_case(host) {
            return Err(WebError::Forbidden(
                "Cross-origin POST rejected.".to_owned(),
            ));
        }
    } else if let Some(referer) = headers.get("referer") {
        let Some(host) = headers.get("host").map(String::as_str) else {
            return Err(WebError::Forbidden(
                "POST with Referer requires Host header.".to_owned(),
            ));
        };
        if referer.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'@') {
            return Err(WebError::Forbidden(
                "Malformed Referer header on mutating request.".to_owned(),
            ));
        }
        let rest = referer
            .strip_prefix("http://")
            .or_else(|| referer.strip_prefix("https://"))
            .ok_or_else(|| {
                WebError::Forbidden("Unsupported Referer scheme on mutating request.".to_owned())
            })?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !authority.eq_ignore_ascii_case(host) {
            return Err(WebError::Forbidden(
                "Cross-origin Referer rejected.".to_owned(),
            ));
        }
    }
    Ok(())
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        let safe_v: String = v.chars().filter(|&c| c != '\r' && c != '\n').collect();
        head.push_str(k);
        head.push_str(": ");
        head.push_str(&safe_v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn workspace_label(cfg: &WebSecurityConfig) -> String {
    cfg.workspace_dir
        .as_ref()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "none".to_owned())
}

fn load_dir_entries(cfg: &WebSecurityConfig, dir: &str) -> Result<Vec<WorkspaceEntry>, WebError> {
    match &cfg.workspace_dir {
        Some(root) => list_workspace_dir(root, dir, cfg.egress),
        None => Ok(Vec::new()),
    }
}

fn load_plan(cfg: &WebSecurityConfig) -> WorkspacePlanBoard {
    match &cfg.workspace_dir {
        Some(root) => load_plan_board(root, cfg.egress).unwrap_or_default(),
        None => WorkspacePlanBoard::default(),
    }
}

fn active_count(auth: &Mutex<WebAuthState>, now_ns: i64) -> usize {
    auth.lock()
        .map(|mut a| a.active_session_count(now_ns))
        .unwrap_or(0)
}

fn record_audit(
    auth: &Mutex<WebAuthState>,
    ts_ns: i64,
    kind: &str,
    actor_role: &str,
    target: &str,
    verdict: &str,
) {
    if let Ok(mut a) = auth.lock() {
        a.record_audit(ts_ns, kind, actor_role, target, verdict);
    }
}

fn load_daemon(cfg: &WebSecurityConfig) -> DaemonSnapshot {
    query_daemon_snapshot(cfg.state_dir.as_deref())
}

fn resolve_tv_focus_tile(query: &BTreeMap<String, String>) -> u64 {
    let mut profile = TvFocusProfile::wallboard_1080p();
    if let Some(raw_focus) = query.get("focus")
        && let Ok(tile_id) = raw_focus.parse::<u64>()
    {
        let _ = profile.focus_tile(tile_id);
    }
    if let Some(raw_dir) = query.get("dir")
        && let Some(dir) = TvFocusProfile::parse_dpad_dir(raw_dir)
    {
        let _ = profile.step(dir);
    }
    profile.active_tile
}

fn render_tv_resp(
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    now_ns: i64,
    refresh_secs: Option<u16>,
    focus_tile: u64,
) -> HttpResponse {
    let label = workspace_label(cfg);
    let plan_board = load_plan(cfg);
    let daemon = load_daemon(cfg);
    let oled_minute_tick = u64::try_from(now_ns.max(0) / 60_000_000_000).unwrap_or(0);
    let view = TvWallboardView {
        egress: cfg.egress,
        workspace_label: &label,
        active_sessions: active_count(auth, now_ns),
        plan_board: &plan_board,
        daemon: &daemon,
        disconnected_secs: 0,
        refresh_secs,
        focus_tile,
        oled_minute_tick,
    };
    HttpResponse::html(200, render_tv_wallboard(&view))
}

#[allow(clippy::too_many_arguments)]
fn render_ws_html(
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    now_ns: i64,
    session: &WebSessionSummary,
    current_dir: &str,
    entries: &[WorkspaceEntry],
    open_file: Option<&crate::workspace::WorkspaceFileView>,
    highlight_line: Option<usize>,
    diff_view: Option<&WorkspaceDiffView>,
    active_session_output: Option<&SessionReadResp>,
    worktree_diff: Option<&WorktreeDiffResp>,
    search_query: &str,
    search_scope_dir: bool,
    search_hits: &[WorkspaceSearchHit],
    probe_form: &PolicyProbeInput,
    decision: Option<(&str, &PolicyDecision)>,
    minted_invite: Option<(&str, i64)>,
    notice: Option<(&str, &str)>,
) -> HttpResponse {
    render_ws_html_with_browser(
        cfg,
        auth,
        now_ns,
        session,
        current_dir,
        entries,
        open_file,
        highlight_line,
        diff_view,
        active_session_output,
        worktree_diff,
        search_query,
        search_scope_dir,
        search_hits,
        probe_form,
        decision,
        minted_invite,
        notice,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_ws_html_with_browser(
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    now_ns: i64,
    session: &WebSessionSummary,
    current_dir: &str,
    entries: &[WorkspaceEntry],
    open_file: Option<&crate::workspace::WorkspaceFileView>,
    highlight_line: Option<usize>,
    diff_view: Option<&WorkspaceDiffView>,
    active_session_output: Option<&SessionReadResp>,
    worktree_diff: Option<&WorktreeDiffResp>,
    search_query: &str,
    search_scope_dir: bool,
    search_hits: &[WorkspaceSearchHit],
    probe_form: &PolicyProbeInput,
    decision: Option<(&str, &PolicyDecision)>,
    minted_invite: Option<(&str, i64)>,
    notice: Option<(&str, &str)>,
    browser_snapshot: Option<&srx_proto::BrowserSnapshotPayload>,
) -> HttpResponse {
    let label = workspace_label(cfg);
    let plan_board = load_plan(cfg);
    let daemon = load_daemon(cfg);
    let audit_events = auth.lock().map(|a| a.recent_audit(16)).unwrap_or_default();
    let view = WorkspaceView {
        egress: cfg.egress,
        session,
        active_sessions: active_count(auth, now_ns),
        workspace_label: &label,
        current_dir,
        entries,
        open_file,
        highlight_line,
        diff_view,
        search_query,
        search_scope_dir,
        search_hits,
        plan_board: &plan_board,
        daemon: &daemon,
        active_session_output,
        worktree_diff,
        audit_events: &audit_events,
        probe_form,
        decision,
        minted_invite,
        notice,
        browser_snapshot,
    };
    HttpResponse::html(200, render_workspace_page_for_view(&view, "threads"))
}

#[allow(clippy::too_many_arguments)]
fn render_ws_html_for_view(
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    now_ns: i64,
    session: &WebSessionSummary,
    current_dir: &str,
    entries: &[WorkspaceEntry],
    active_view: &str,
    notice: Option<(&str, &str)>,
) -> HttpResponse {
    let label = workspace_label(cfg);
    let plan_board = load_plan(cfg);
    let daemon = load_daemon(cfg);
    let audit_events = auth.lock().map(|a| a.recent_audit(16)).unwrap_or_default();
    let probe = PolicyProbeInput::default();
    let view = WorkspaceView {
        egress: cfg.egress,
        session,
        active_sessions: active_count(auth, now_ns),
        workspace_label: &label,
        current_dir,
        entries,
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &plan_board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &audit_events,
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice,
        browser_snapshot: None,
    };
    HttpResponse::html(200, render_workspace_page_for_view(&view, active_view))
}

const WORKSPACE_STRIPPED_APPEARANCE_KEYS: &[&str] = &[
    "theme",
    "theme_mode",
    "theme_slug",
    "theme_family",
    "ui_density",
    "density",
    "buffer_line_height",
    "cvd_safe",
    "morph_profile",
];

fn strip_jsonc_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn sanitize_workspace_zed_settings(raw: &str) -> (String, Vec<String>) {
    let cleaned = strip_jsonc_comments(raw);
    let mut stripped = Vec::new();
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return (raw.to_owned(), stripped);
    };
    if let Some(obj) = val.as_object_mut() {
        for &key in WORKSPACE_STRIPPED_APPEARANCE_KEYS {
            if obj.remove(key).is_some() {
                stripped.push(key.to_owned());
            }
        }
    }
    let sanitized = serde_json::to_string(&val).unwrap_or_else(|_| raw.to_owned());
    (sanitized, stripped)
}

fn is_missing_marketplace_cache_error(err: &WebError) -> bool {
    if !matches!(err, WebError::BadRequest(_)) {
        return false;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("cache directory unavailable")
        || lower.contains("no such file or directory")
}

fn resolve_marketplace_page(
    state_dir: &Path,
    mq: &MarketQuery,
    shard_id: Option<&str>,
    now_utc_secs: i64,
) -> Result<crate::market::MarketCatalogPage, WebError> {
    #[cfg(unix)]
    if state_dir.join("client.sock").exists() {
        let req = srx_proto::MarketSearchReq {
            query: mq.query.clone(),
            class: mq.class.clone(),
            facet: mq.facet.clone(),
            tap: Some(mq.tap.clone()),
            shard_id: shard_id.map(str::to_owned),
            limit: u16::try_from(mq.limit).ok(),
            include_tombstone: mq.include_tombstone,
        };
        return search_daemon_marketplace(state_dir, &req).map(catalog_page_from_rpc);
    }
    browse_state_dir_marketplace(state_dir, mq, shard_id, now_utc_secs)
}

fn parse_market_query(query: &BTreeMap<String, String>) -> Result<MarketQuery, WebError> {
    let limit = match query.get("limit") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| WebError::BadRequest("Invalid marketplace limit value.".to_owned()))?,
        None => DEFAULT_MARKET_LIMIT,
    };
    let include_tombstone = matches!(
        query.get("include_tombstone").map(String::as_str),
        Some("1") | Some("true")
    );
    let mq = MarketQuery {
        query: query.get("q").cloned().unwrap_or_default(),
        class: query.get("class").filter(|s| !s.is_empty()).cloned(),
        facet: query.get("facet").filter(|s| !s.is_empty()).cloned(),
        tap: query
            .get("tap")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| srx_proto::HUB_DEFAULT_TAP_ID.to_owned()),
        limit,
        include_tombstone,
    };
    validate_market_query(&mq)?;
    Ok(mq)
}

fn validate_outliner_ssr_path(rel_path: &str) -> Result<&str, WebError> {
    if rel_path.len() > 512 || !srx_policy::is_safe_vault_rel_path(rel_path) {
        return Err(WebError::BadRequest("Invalid outliner path.".to_owned()));
    }
    Ok(rel_path)
}

fn validate_outliner_slug(slug: &str) -> Result<&str, WebError> {
    if slug.is_empty()
        || slug.len() > 256
        || slug.contains('/')
        || slug.contains('\\')
        || slug.contains("..")
        || slug
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(WebError::BadRequest("Invalid outliner slug.".to_owned()));
    }
    Ok(slug)
}

fn confine_outliner_vault_root(workspace_dir: &Path, raw_root: &str) -> Result<String, WebError> {
    if raw_root.trim().is_empty()
        || raw_root.len() > 4096
        || raw_root
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(WebError::BadRequest("Invalid vault_root.".to_owned()));
    }
    let raw_path = Path::new(raw_root);
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(WebError::Forbidden(
            "Parent traversal in vault_root rejected.".to_owned(),
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(raw_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(WebError::Forbidden(
            "Refusing symlink or non-directory vault_root.".to_owned(),
        ));
    }
    let canon_ws = std::fs::canonicalize(workspace_dir)
        .map_err(|_| WebError::Forbidden("Workspace directory unavailable.".to_owned()))?;
    let canon_vault = std::fs::canonicalize(raw_path)
        .map_err(|_| WebError::Forbidden("Vault root unavailable.".to_owned()))?;
    if canon_vault != canon_ws && !canon_vault.starts_with(&canon_ws) {
        return Err(WebError::Forbidden(
            "Vault root escapes configured workspace.".to_owned(),
        ));
    }
    Ok(canon_vault.to_string_lossy().into_owned())
}

fn dispatch(
    req: &HttpRequest,
    peer: SocketAddr,
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
    app_css: &[u8],
    icons_sprite: &[u8],
) -> HttpResponse {
    let client_ip = peer.ip().to_string();
    let now_ns = system_now_ns();
    let loopback = is_loopback_bind(&cfg.bind);
    let peer_loopback = peer.ip().is_loopback();

    if !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS")
        && let Err(err) = check_same_origin_post(&req.headers)
    {
        return if req.path.starts_with("/api/") {
            HttpResponse::err_json(&err)
        } else {
            HttpResponse::err_html(cfg.egress, &err)
        };
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            if req.query.get("mode").map(String::as_str) == Some("tv") {
                if !loopback || !peer_loopback {
                    let authed = bearer_token(&req.headers)
                        .and_then(|tok| {
                            auth.lock()
                                .ok()
                                .and_then(|mut a| a.get_session(tok, now_ns))
                        })
                        .is_some();
                    if !authed {
                        return HttpResponse::err_html(
                            cfg.egress,
                            &WebError::Unauthorized(
                                "TV wallboard requires authenticated session on remote bind."
                                    .to_owned(),
                            ),
                        );
                    }
                }
                let refresh_secs = req
                    .query
                    .get("refresh")
                    .and_then(|s| s.parse::<u16>().ok())
                    .map(|n| n.clamp(5, 300));
                let focus_tile = resolve_tv_focus_tile(&req.query);
                return render_tv_resp(cfg, auth, now_ns, refresh_secs, focus_tile);
            }
            if let Some(root) = &cfg.root_dir
                && let Ok(bytes) = serve_confined_file(root, "index.html")
            {
                return HttpResponse {
                    status: 200,
                    reason: "OK",
                    content_type: "text/html; charset=utf-8",
                    headers: document_headers(),
                    body: bytes,
                };
            }
            let node_hex = auth
                .lock()
                .map(|a| a.host_node_id_hex())
                .unwrap_or_default();
            HttpResponse::html(
                200,
                render_pairing_page(cfg.egress, loopback, &node_hex, None, cfg.relay_urls.len()),
            )
        }
        ("GET", "/editor" | "/ide") => {
            let rel_path = req.query.get("path").map(String::as_str);
            HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/html; charset=utf-8",
                headers: editor_document_headers(),
                body: crate::ui::render_editor_island_page(cfg.egress, rel_path).into_bytes(),
            }
        }
        ("GET", "/notes") => {
            let empty_pages = srx_proto::GraphPageListResp {
                graph_rev: 0,
                pages: Vec::new(),
                next_cursor: None,
                has_more: false,
                cas_overflow_digest: None,
            };
            HttpResponse::html(200, crate::outliner::render_notes_page(&empty_pages, None))
        }
        ("GET", "/journal") => {
            let rel_path = req
                .query
                .get("path")
                .map(String::as_str)
                .unwrap_or("journals/today.md");
            match validate_outliner_ssr_path(rel_path) {
                Ok(safe_path) => HttpResponse::html(
                    200,
                    crate::outliner::render_journal_page(safe_path, "", None),
                ),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/agenda") => {
            let empty_q = srx_proto::GraphQueryResp {
                graph_rev: 0,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
                cas_overflow_digest: None,
                diagnostic: None,
            };
            HttpResponse::html(200, crate::outliner::render_agenda_page(&empty_q))
        }
        ("GET", "/neighbors") => {
            let center = req.query.get("slug").map(String::as_str).unwrap_or("index");
            match validate_outliner_slug(center) {
                Ok(safe_slug) => {
                    let model = srx_kit::NeighborTreeModel {
                        center_slug: safe_slug.to_owned(),
                        max_depth: 1,
                        nodes: Vec::new(),
                        edges: Vec::new(),
                        truncated: false,
                    };
                    HttpResponse::html(200, crate::outliner::render_neighbors_page(&model))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/srs") => HttpResponse::html(200, crate::outliner::render_srs_page(&[], 0)),
        ("GET", "/graph") => {
            let empty_layout = srx_proto::GraphForceLayoutResp {
                graph_rev: 0,
                iterations_run: 0,
                truncated: false,
                nodes: Vec::new(),
                edges: Vec::new(),
            };
            HttpResponse::html(200, crate::outliner::render_graph_page(&empty_layout))
        }
        ("GET", "/outliner") => {
            let rel_path = req
                .query
                .get("path")
                .map(String::as_str)
                .unwrap_or("journals/today.md");
            match validate_outliner_ssr_path(rel_path) {
                Ok(safe_path) => HttpResponse {
                    status: 200,
                    reason: "OK",
                    content_type: "text/html; charset=utf-8",
                    headers: editor_document_headers(),
                    body: crate::outliner::render_outliner_island_page(safe_path).into_bytes(),
                },
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/tv") => {
            if !loopback || !peer_loopback {
                let authed = bearer_token(&req.headers)
                    .and_then(|tok| {
                        auth.lock()
                            .ok()
                            .and_then(|mut a| a.get_session(tok, now_ns))
                    })
                    .is_some();
                if !authed {
                    return HttpResponse::err_html(
                        cfg.egress,
                        &WebError::Unauthorized(
                            "TV wallboard requires authenticated session on remote bind."
                                .to_owned(),
                        ),
                    );
                }
            }
            let refresh_secs = req
                .query
                .get("refresh")
                .and_then(|s| s.parse::<u16>().ok())
                .map(|n| n.clamp(5, 300));
            let focus_tile = resolve_tv_focus_tile(&req.query);
            render_tv_resp(cfg, auth, now_ns, refresh_secs, focus_tile)
        }
        ("POST", "/") if req.query.get("mode").map(String::as_str) == Some("tv") => {
            let tv =
                TvSanitizedView::new("Sharbh TV", "READ-ONLY", TV_OVERSCAN_PERCENT as u8, 0, None);
            let _ = tv.authorize_mutation();
            record_audit(auth, now_ns, "tv_mutation", "Kiosk", "/?mode=tv", "DENY");
            HttpResponse::err_html(
                cfg.egress,
                &WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ),
            )
        }
        ("POST", "/tv") => {
            let tv =
                TvSanitizedView::new("Sharbh TV", "READ-ONLY", TV_OVERSCAN_PERCENT as u8, 0, None);
            let _ = tv.authorize_mutation();
            record_audit(auth, now_ns, "tv_mutation", "Kiosk", "/tv", "DENY");
            HttpResponse::err_html(
                cfg.egress,
                &WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ),
            )
        }
        ("GET", "/marketplace") => {
            if !loopback || !peer_loopback {
                let authed = bearer_token(&req.headers)
                    .and_then(|tok| {
                        auth.lock()
                            .ok()
                            .and_then(|mut a| a.get_session(tok, now_ns))
                    })
                    .is_some();
                if !authed {
                    return HttpResponse::err_html(
                        cfg.egress,
                        &WebError::Unauthorized(
                            "Marketplace requires authenticated session on remote bind.".to_owned(),
                        ),
                    );
                }
            }
            let mq = match parse_market_query(&req.query) {
                Ok(q) => q,
                Err(err) => return HttpResponse::err_html(cfg.egress, &err),
            };
            let shard_id = req
                .query
                .get("shard")
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let q_disp = sanitize_catalog_text(&mq.query);
            let cls_disp = mq
                .class
                .as_deref()
                .map(sanitize_catalog_text)
                .unwrap_or_default();
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::html(
                    200,
                    render_marketplace_page_for_tap(
                        cfg.egress,
                        None,
                        &mq.tap,
                        &q_disp,
                        &cls_disp,
                        shard_id,
                        Some("No --state-dir configured; offline Hub cache is unavailable."),
                    ),
                );
            };
            let now_utc_secs = now_ns / 1_000_000_000;
            match resolve_marketplace_page(sd, &mq, shard_id, now_utc_secs) {
                Ok(page) => HttpResponse::html(
                    200,
                    render_marketplace_page_for_tap(
                        cfg.egress,
                        Some(&page),
                        &mq.tap,
                        &q_disp,
                        &cls_disp,
                        shard_id,
                        None,
                    ),
                ),
                Err(err) if is_missing_marketplace_cache_error(&err) && shard_id.is_none() => {
                    let msg = if mq.tap == srx_proto::HUB_DEFAULT_TAP_ID {
                        "No verified Sharbh Hub snapshot cached yet. Run `srx hub sync` to populate the local catalog.".to_owned()
                    } else {
                        let tap_disp = sanitize_catalog_text(&mq.tap);
                        format!(
                            "No verified {tap_disp} tap snapshot cached yet. Run `srx hub sync --brand {tap_disp}` to populate the local catalog."
                        )
                    };
                    HttpResponse::html(
                        200,
                        render_marketplace_page_for_tap(
                            cfg.egress,
                            None,
                            &mq.tap,
                            &q_disp,
                            &cls_disp,
                            shard_id,
                            Some(&msg),
                        ),
                    )
                }
                Err(err) => HttpResponse::err_html(cfg.egress, &err),
            }
        }
        ("POST", "/marketplace") => {
            record_audit(
                auth,
                now_ns,
                "marketplace_mutation",
                "Client",
                "/marketplace",
                "DENY",
            );
            HttpResponse::err_html(
                cfg.egress,
                &WebError::Forbidden("Marketplace surface is strictly read-only.".to_owned()),
            )
        }
        ("GET", "/delta") | ("GET", "/delta/thread") => {
            let filter_wt = req.query.get("worktree").and_then(|raw| {
                let t = raw.trim();
                if !t.is_empty()
                    && t.len() <= 128
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    Some(t.to_owned())
                } else {
                    None
                }
            });
            let filter_thread = req.query.get("thread").and_then(|raw| {
                let t = raw.trim();
                if !t.is_empty()
                    && t.len() <= 128
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    Some(t.to_owned())
                } else {
                    None
                }
            });
            let mut summary = DeltaWebSummary {
                workspace_name: cfg
                    .workspace_dir
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("sharbh")
                    .to_owned(),
                zed_settings_loaded: false,
                base_keymap: "VSCode".to_owned(),
                layout_style: "Classic".to_owned(),
                theme_mode: "System".to_owned(),
                tab_size: 4,
                relative_line_numbers: false,
                stripped_unsafe_keys: Vec::new(),
                thread_id: filter_thread
                    .clone()
                    .unwrap_or_else(|| "thread-main".to_owned()),
                active_worktree: "vwt-main".to_owned(),
                daemon_connected: false,
                worktree_count: 1,
                op_count: 0,
                worktrees: vec!["vwt-main (main, head=0)".to_owned()],
                selected_thread: filter_thread.clone(),
                selected_worktree: filter_wt.clone(),
                blame_result: None,
                recent_ops: Vec::new(),
                open_comments: Vec::new(),
                peer_cursors: Vec::new(),
            };
            if let Some(sd) = cfg.state_dir.as_deref()
                && let Ok(snap) = fetch_daemon_delta_snapshot(sd)
            {
                summary.daemon_connected = true;
                summary.active_worktree = snap.active_worktree_id;
                summary.worktree_count = snap.worktrees.len();
                summary.op_count = snap.ops.len();
                summary.worktrees = snap
                    .worktrees
                    .iter()
                    .take(64)
                    .map(|w| format!("{} ({}, head={})", w.id, w.name, w.head_op_id))
                    .collect();
                summary.recent_ops = snap
                    .ops
                    .iter()
                    .rev()
                    .filter(|o| filter_wt.as_deref().is_none_or(|wt| o.worktree_id == wt))
                    .filter(|o| {
                        filter_thread
                            .as_deref()
                            .is_none_or(|tid| o.thread_id == tid)
                    })
                    .take(10)
                    .map(|o| {
                        format!(
                            "#{} {} {}:{}..{} {}",
                            o.op_id,
                            o.author_label,
                            o.file_path,
                            o.line_start,
                            o.line_end,
                            o.summary
                        )
                    })
                    .collect();
                summary.open_comments = snap
                    .comments
                    .iter()
                    .filter(|c| !c.resolved)
                    .filter(|c| {
                        filter_thread
                            .as_deref()
                            .is_none_or(|tid| c.thread_id == tid)
                    })
                    .take(10)
                    .map(|c| {
                        format!(
                            "{}:{} ({}): {}",
                            c.file_path, c.line_1based, c.author, c.body
                        )
                    })
                    .collect();
            }
            if let Some(sd) = cfg.state_dir.as_deref()
                && let Ok(resp) = fetch_daemon_collab_cursors(
                    sd,
                    &srx_proto::CollabPeerCursorsReq {
                        room_id: summary.thread_id.clone(),
                        doc_id: None,
                    },
                )
            {
                summary.peer_cursors = resp
                    .cursors
                    .into_iter()
                    .take(64)
                    .map(|c| {
                        let raw = format!(
                            "{} -> {}:{}:{} (lamport {})",
                            c.device_label, c.doc_id, c.line, c.col, c.updated_lamport
                        );
                        sanitize_terminal_output(&raw)
                    })
                    .collect();
            }
            if let Some(raw_blame) = req.query.get("blame") {
                let parsed_blame = raw_blame.trim().rsplit_once(':').and_then(|(fp, ln_s)| {
                    let ln = ln_s.parse::<usize>().ok()?;
                    let bad_char = fp.chars().any(|c| {
                        c.is_control()
                            || matches!(
                                c,
                                '\u{061C}'
                                    | '\u{200B}'..='\u{200F}'
                                    | '\u{202A}'..='\u{202E}'
                                    | '\u{2060}'..='\u{206F}'
                                    | '\u{FEFF}'
                            )
                    });
                    if fp.is_empty()
                        || fp.len() > 1_024
                        || fp.starts_with('/')
                        || fp.contains('\\')
                        || fp.contains("..")
                        || bad_char
                        || ln == 0
                    {
                        return None;
                    }
                    Some((fp.to_owned(), ln))
                });
                if let Some((file_path, line_1based)) = parsed_blame {
                    if let Some(sd) = cfg.state_dir.as_deref() {
                        match blame_daemon_delta(
                            sd,
                            &srx_proto::DeltaBlameReq {
                                file_path: file_path.clone(),
                                line_1based,
                            },
                        ) {
                            Ok(resp) => {
                                if let Some(op) = resp.op {
                                    summary.blame_result = Some(format!(
                                        "{file_path}:{line_1based} -> {} (op #{}): {}",
                                        op.author_label, op.op_id, op.summary
                                    ));
                                } else {
                                    summary.blame_result = Some(format!(
                                        "No provenance recorded for {file_path}:{line_1based}."
                                    ));
                                }
                            }
                            Err(_) => {
                                summary.blame_result = Some(format!(
                                    "Offline: cannot query blame for {file_path}:{line_1based}."
                                ));
                            }
                        }
                    } else {
                        summary.blame_result = Some(format!(
                            "Offline snapshot: no live srxd configured for {file_path}:{line_1based}."
                        ));
                    }
                } else {
                    summary.blame_result =
                        Some("Invalid blame target (expected relative path:line).".to_owned());
                }
            }
            if let Some(root) = cfg.workspace_dir.as_deref() {
                let settings_path = root.join(".zed").join("settings.json");
                if let Ok(meta) = fs::symlink_metadata(&settings_path)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && meta.len() <= 256 * 1024
                    && let Ok(raw) = fs::read_to_string(&settings_path)
                {
                    let (sanitized_raw, stripped_appearance) =
                        sanitize_workspace_zed_settings(&raw);
                    if let Ok(mut imported) = srx_kit::import_zed_settings_jsonc(
                        &sanitized_raw,
                        srx_kit::SettingScope::Workspace,
                    ) {
                        // INV-SURF-02: untrusted workspace config cannot alter theme or density.
                        imported.settings.theme = srx_kit::ZedThemeSelection::default();
                        imported.settings.buffer_line_height = srx_kit::ZedLineHeight::default();
                        for key in stripped_appearance {
                            if !imported.ignored_unsafe_keys.contains(&key) {
                                imported.ignored_unsafe_keys.push(key);
                            }
                        }
                        summary.zed_settings_loaded = true;
                        summary.base_keymap = imported.settings.base_keymap.label().to_owned();
                        summary.layout_style = imported.settings.layout_style.label().to_owned();
                        summary.theme_mode = imported.settings.theme.mode.label().to_owned();
                        summary.tab_size = imported.settings.tab_size;
                        summary.relative_line_numbers = imported.settings.relative_line_numbers;
                        summary.stripped_unsafe_keys = imported.ignored_unsafe_keys;
                    }
                }
            }
            HttpResponse::html(200, render_delta_thread_page(cfg.egress, &summary))
        }
        ("POST", "/delta") | ("POST", "/delta/thread") => {
            record_audit(auth, now_ns, "delta_mutation", "Client", "/delta", "DENY");
            HttpResponse {
                status: 405,
                reason: "Method Not Allowed",
                content_type: "text/html; charset=utf-8",
                headers: vec![
                    ("X-Content-Type-Options", "nosniff".to_owned()),
                    ("Allow", "GET".to_owned()),
                ],
                body: render_error_page(
                    cfg.egress,
                    "405",
                    "Delta thread view is strictly read-only.",
                )
                .into_bytes(),
            }
        }
        ("GET", "/assets/app.css") => {
            let font_css = build_root_font_face_css(cfg.root_dir.as_deref());
            let body = if font_css.is_empty() {
                app_css.to_vec()
            } else {
                let mut combined = Vec::with_capacity(font_css.len() + app_css.len());
                combined.extend_from_slice(font_css.as_bytes());
                combined.extend_from_slice(app_css);
                combined
            };
            HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/css; charset=utf-8",
                headers: vec![
                    ("X-Content-Type-Options", "nosniff".to_owned()),
                    ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
                    ("Cache-Control", "no-store".to_owned()),
                ],
                body,
            }
        }
        ("GET", "/assets/icons.svg") => HttpResponse {
            status: 200,
            reason: "OK",
            content_type: "image/svg+xml; charset=utf-8",
            headers: vec![
                ("X-Content-Type-Options", "nosniff".to_owned()),
                ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
                ("Cache-Control", "no-store".to_owned()),
            ],
            body: icons_sprite.to_vec(),
        },
        ("GET", "/worker") | ("GET", "/worker.js") => match worker_headers(cfg) {
            Ok(headers) => HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/plain; charset=utf-8",
                headers,
                body: b"// srx-web Dedicated Worker boundary (v0.3.0 wasm32 slot)\n".to_vec(),
            },
            Err(err) => HttpResponse::err_json(&err),
        },
        ("GET", "/api/v1/health") => HttpResponse::json(
            200,
            json!({
                "status": "ok",
                "surface": "web",
                "origin_isolated": true,
                "egress": format!("{:?}", cfg.egress),
                "pinned_relays": cfg.relay_urls.len(),
                "workspace_attached": cfg.workspace_dir.is_some(),
                "daemon_bridged": cfg.state_dir.is_some(),
                "cookies": 0,
                "web_storage": 0,
            }),
        ),
        ("POST", "/pair/local") => {
            if !loopback || !peer_loopback {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Loopback pairing disabled on remote bind.".to_owned()),
                );
            }
            let res = auth
                .lock()
                .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))
                .and_then(|mut a| {
                    let ticket = a.mint_ticket(60, None, now_ns)?;
                    a.claim_ticket(&ticket, &client_ip, None, now_ns)
                });
            match res {
                Ok(session) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pair_claim",
                        &session.role,
                        "/pair/claim",
                        "OK",
                    );
                    let entries = load_dir_entries(cfg, "").unwrap_or_default();
                    let probe = PolicyProbeInput::default();
                    render_ws_html(
                        cfg,
                        auth,
                        now_ns,
                        &session,
                        "",
                        &entries,
                        None,
                        None,
                        None,
                        None,
                        None,
                        "",
                        false,
                        &[],
                        &probe,
                        None,
                        None,
                        None,
                    )
                }
                Err(err) => HttpResponse::err_html(cfg.egress, &err),
            }
        }
        ("POST", "/pair/claim") => {
            let form = parse_form(&req.body);
            let ticket_json = form.get("ticket_json").map(String::as_str).unwrap_or("");
            let expected_sas = form
                .get("expected_sas")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty());
            let parsed: Result<PairingTicket, WebError> = serde_json::from_str(ticket_json)
                .map_err(|e| WebError::PairingTicketRejected(format!("Invalid ticket JSON: {e}")));
            let res = parsed.and_then(|ticket| {
                let mut a = auth
                    .lock()
                    .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))?;
                a.claim_ticket(&ticket, &client_ip, expected_sas, now_ns)
            });
            match res {
                Ok(session) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pair_claim",
                        &session.role,
                        "/pair/claim",
                        "OK",
                    );
                    let entries = load_dir_entries(cfg, "").unwrap_or_default();
                    let probe = PolicyProbeInput::default();
                    render_ws_html(
                        cfg,
                        auth,
                        now_ns,
                        &session,
                        "",
                        &entries,
                        None,
                        None,
                        None,
                        None,
                        None,
                        "",
                        false,
                        &[],
                        &probe,
                        None,
                        None,
                        None,
                    )
                }
                Err(err) => HttpResponse::err_html(cfg.egress, &err),
            }
        }
        ("POST", "/workspace/browse") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = match load_dir_entries(cfg, dir) {
                Ok(list) => list,
                Err(err) => {
                    let root_entries = load_dir_entries(cfg, "").unwrap_or_default();
                    let probe = PolicyProbeInput::default();
                    let msg = err.to_string();
                    return render_ws_html(
                        cfg,
                        auth,
                        now_ns,
                        &session,
                        "",
                        &root_entries,
                        None,
                        None,
                        None,
                        None,
                        None,
                        "",
                        false,
                        &[],
                        &probe,
                        None,
                        None,
                        Some(("alert-bad", &msg)),
                    );
                }
            };
            let mut open_file = None;
            let mut notice_owned = None;
            if let Some(file_rel) = form
                .get("file")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                if let Some(root) = &cfg.workspace_dir {
                    match read_workspace_file(root, file_rel, cfg.egress) {
                        Ok(fv) => {
                            record_audit(auth, now_ns, "file_read", &session.role, file_rel, "OK");
                            open_file = Some(fv);
                        }
                        Err(err) => {
                            record_audit(
                                auth,
                                now_ns,
                                "file_read",
                                &session.role,
                                file_rel,
                                "DENY",
                            );
                            notice_owned = Some(err.to_string());
                        }
                    }
                } else {
                    notice_owned = Some("No --workspace directory configured.".to_owned());
                }
            }
            let hl_line = form
                .get("line")
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&n| n > 0);
            let probe = PolicyProbeInput::default();
            let notice = notice_owned.as_deref().map(|m| ("alert-bad", m));
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                open_file.as_ref(),
                hl_line,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                notice,
            )
        }
        ("POST", "/workspace/search") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let query = form.get("query").map(String::as_str).unwrap_or("");
            let scope_dir = form.contains_key("scope_dir");
            let scope_rel = if scope_dir { dir } else { "" };
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let (hits, notice_owned) = match &cfg.workspace_dir {
                Some(root) => {
                    match search_workspace_files_scoped(root, scope_rel, query, cfg.egress) {
                        Ok(h) => {
                            let target = if scope_rel.is_empty() {
                                query.to_owned()
                            } else {
                                format!("{scope_rel}: {query}")
                            };
                            record_audit(auth, now_ns, "search", &session.role, &target, "OK");
                            (h, None)
                        }
                        Err(e) => {
                            record_audit(auth, now_ns, "search", &session.role, scope_rel, "DENY");
                            (Vec::new(), Some(e.to_string()))
                        }
                    }
                }
                None => (
                    Vec::new(),
                    Some("No --workspace directory configured.".to_owned()),
                ),
            };
            let notice = notice_owned.as_deref().map(|m| ("alert-bad", m));
            render_ws_html(
                cfg, auth, now_ns, &session, dir, &entries, None, None, None, None, None, query,
                scope_dir, &hits, &probe, None, None, notice,
            )
        }
        ("POST", "/workspace/diff") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let path_a = form.get("path_a").map(String::as_str).unwrap_or("");
            let path_b = form.get("path_b").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let (diff_view, notice_owned) = match &cfg.workspace_dir {
                Some(root) => match diff_workspace_files(root, path_a, path_b, cfg.egress) {
                    Ok(dv) => {
                        record_audit(
                            auth,
                            now_ns,
                            "file_diff",
                            &session.role,
                            &format!("{} vs {}", dv.path_a, dv.path_b),
                            "OK",
                        );
                        (Some(dv), None)
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "file_diff",
                            &session.role,
                            &format!("{path_a} vs {path_b}"),
                            "DENY",
                        );
                        (None, Some(e.to_string()))
                    }
                },
                None => (
                    None,
                    Some("No --workspace directory configured.".to_owned()),
                ),
            };
            let notice = notice_owned.as_deref().map(|m| ("alert-bad", m));
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                diff_view.as_ref(),
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                notice,
            )
        }
        ("POST", "/workspace/daemon/approval") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_approval",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can decide approvals.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let approval_id = form
                .get("approval_id")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let allow = match form.get("allow").map(String::as_str) {
                Some("1") => Ok(true),
                Some("0") => Ok(false),
                _ => Err(WebError::BadRequest(
                    "Missing or invalid allow value (expected 1 or 0).".to_owned(),
                )),
            };
            let notice_res = match (allow, &cfg.state_dir) {
                (Err(e), _) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_approval",
                        &session.role,
                        &approval_id,
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
                (Ok(allow_val), Some(sd)) => {
                    let req_body = ApprovalDecideReq {
                        approval_id: approval_id.clone(),
                        allow: allow_val,
                        actor: "web-operator".to_owned(),
                        note: None,
                        payload_blake3: None,
                    };
                    match decide_daemon_approval(sd, &req_body) {
                        Ok(rec) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_approval",
                                &session.role,
                                &format!("{} ({})", rec.id, rec.status),
                                "OK",
                            );
                            (
                                "alert-ok",
                                format!("Approval {} updated to {}.", rec.id, rec.status),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_approval",
                                &session.role,
                                &approval_id,
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    }
                }
                (Ok(_), None) => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/ptc/resume") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_resume_form",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can resume Code Mode approvals.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let notice_res = (|| -> Result<(&'static str, String), String> {
                let checkpoint_id = parse_fixed_hex::<16>(
                    form.get("checkpoint_id").map(String::as_str).unwrap_or(""),
                    "checkpoint_id",
                )?;
                let session_id = srx_proto::SessionId(parse_fixed_hex::<16>(
                    form.get("session_id").map(String::as_str).unwrap_or(""),
                    "session_id",
                )?);
                let approval_nonce = parse_fixed_hex::<32>(
                    form.get("approval_nonce").map(String::as_str).unwrap_or(""),
                    "approval_nonce",
                )?;
                let approved = match form.get("decision").map(String::as_str) {
                    Some("approve" | "1") => true,
                    Some("deny" | "0") => false,
                    _ => return Err("Invalid decision (expected approve or deny).".to_owned()),
                };
                let resume_req = srx_proto::PtcResumeReq {
                    checkpoint_id,
                    session_id,
                    approval_nonce,
                    approved,
                    approval_receipt: None,
                    declassification: None,
                };
                resume_req.validate()?;
                let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned()
                })?;
                match invoke_daemon_ptc_resume(sd, &resume_req) {
                    Ok(rep) => {
                        record_audit(
                            auth,
                            now_ns,
                            "ptc_resume_form",
                            &session.role,
                            if approved { "approve" } else { "deny" },
                            "OK",
                        );
                        let outcome = match rep.outcome {
                            srx_proto::PtcScriptOutcome::Completed { .. } => "completed",
                            srx_proto::PtcScriptOutcome::Suspended { .. } => "suspended",
                            srx_proto::PtcScriptOutcome::Failed { .. } => "failed",
                            srx_proto::PtcScriptOutcome::PolicyBlocked { .. } => "policy_blocked",
                            srx_proto::PtcScriptOutcome::BudgetExceeded { .. } => "budget_exceeded",
                            srx_proto::PtcScriptOutcome::Cancelled { .. } => "cancelled",
                        };
                        Ok(("alert-ok", format!("Code Mode resume finished: {outcome}.")))
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "ptc_resume_form",
                            &session.role,
                            "ipc",
                            "DENY",
                        );
                        Err(e.to_string())
                    }
                }
            })()
            .unwrap_or_else(|msg| {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_resume_form",
                    &session.role,
                    "invalid",
                    "DENY",
                );
                ("alert-bad", msg)
            });
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/ptc/rollback") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_rollback_form",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can roll back Code Mode edits.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let notice_res = (|| -> Result<(&'static str, String), String> {
                let raw_handle = form.get("handle_json").map(String::as_str).unwrap_or("");
                let handle: srx_proto::TurnRollbackHandle = serde_json::from_str(raw_handle)
                    .map_err(|e| format!("Invalid rollback handle JSON: {e}"))?;
                let rollback_req = srx_proto::PtcRollbackReq { handle };
                rollback_req.validate()?;
                let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned()
                })?;
                match invoke_daemon_ptc_rollback(sd, &rollback_req) {
                    Ok(rep) => {
                        record_audit(
                            auth,
                            now_ns,
                            "ptc_rollback_form",
                            &session.role,
                            &format!("{} paths", rep.rolled_back_paths.len()),
                            "OK",
                        );
                        Ok((
                            "alert-ok",
                            format!(
                                "Rolled back {} Code Mode path(s).",
                                rep.rolled_back_paths.len()
                            ),
                        ))
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "ptc_rollback_form",
                            &session.role,
                            "ipc",
                            "DENY",
                        );
                        Err(e.to_string())
                    }
                }
            })()
            .unwrap_or_else(|msg| {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_rollback_form",
                    &session.role,
                    "invalid",
                    "DENY",
                );
                ("alert-bad", msg)
            });
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/run") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "daemon_run", &session.role, "form", "DENY");
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can update runs.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let run_id = form
                .get("run_id")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let status = form
                .get("status")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let notice_res = match &cfg.state_dir {
                Some(sd) => {
                    let req_body = RunUpdateReq {
                        run_id: run_id.clone(),
                        status: status.clone(),
                    };
                    match update_daemon_run(sd, &req_body) {
                        Ok(rec) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_run",
                                &session.role,
                                &format!("{} -> {}", rec.id, rec.status),
                                "OK",
                            );
                            (
                                "alert-ok",
                                format!("Run {} updated to {}.", rec.id, rec.status),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_run",
                                &session.role,
                                &run_id,
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    }
                }
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree/create") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worktree_create",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can create worktrees.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let slug = form
                .get("slug")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let branch = form
                .get("branch")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let base_ref = form
                .get("base_ref")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let notice_res = match &cfg.state_dir {
                Some(sd) => match create_daemon_worktree(
                    sd,
                    &WorktreeCreateReq {
                        slug,
                        branch,
                        base_ref,
                        cow_seed: false,
                    },
                ) {
                    Ok(rec) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_worktree_create",
                            &session.role,
                            &rec.slug,
                            "OK",
                        );
                        ("alert-ok", format!("Worktree '{}' created.", rec.slug))
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_worktree_create",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree/card") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worktree_card",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can update worktree cards.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let id = form
                .get("worktree_id")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let state_raw = form.get("card_state").map(String::as_str).unwrap_or("");
            let notice_res = match (&cfg.state_dir, parse_worktree_card_state(state_raw)) {
                (Some(sd), Ok(card_state)) => {
                    match update_daemon_worktree_card(sd, &WorktreeCardUpdateReq { id, card_state })
                    {
                        Ok(rec) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_worktree_card",
                                &session.role,
                                &format!("{} -> {}", rec.slug, rec.card_state.as_str()),
                                "OK",
                            );
                            (
                                "alert-ok",
                                format!(
                                    "Worktree '{}' moved to {}.",
                                    rec.slug,
                                    rec.card_state.as_str()
                                ),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_worktree_card",
                                &session.role,
                                "form",
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    }
                }
                (None, _) => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
                (Some(_), Err(e)) => ("alert-bad", e.to_string()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree/remove") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worktree_remove",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can remove worktrees.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let id = form
                .get("worktree_id")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let force = form
                .get("force")
                .map(|v| matches!(v.as_str(), "1" | "true" | "on" | "yes"))
                .unwrap_or(false);
            let notice_res = match &cfg.state_dir {
                Some(sd) => match remove_daemon_worktree(
                    sd,
                    &WorktreeRemoveReq {
                        id: id.clone(),
                        force,
                    },
                ) {
                    Ok(()) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_worktree_remove",
                            &session.role,
                            &id,
                            "OK",
                        );
                        ("alert-ok", format!("Worktree '{id}' removed."))
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_worktree_remove",
                            &session.role,
                            &id,
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/run/create") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_run_create",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can create runs.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let name = form
                .get("name")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let worktree_id = form
                .get("worktree_id")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let max_depth = form
                .get("max_depth")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| s.parse::<u32>().ok());
            let notice_res = match &cfg.state_dir {
                Some(sd) => match create_daemon_run(
                    sd,
                    &RunCreateReq {
                        name,
                        worktree_id,
                        max_depth,
                    },
                ) {
                    Ok(rec) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_run_create",
                            &session.role,
                            &rec.id,
                            "OK",
                        );
                        (
                            "alert-ok",
                            format!("Run '{}' created ({}).", rec.name, rec.id),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_run_create",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/gate/resolve") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_gate_resolve",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can resolve gates.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let gate_id = form
                .get("gate_id")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let decision = form
                .get("decision")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let note = form
                .get("note")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let notice_res = match &cfg.state_dir {
                Some(sd) => match resolve_daemon_gate(
                    sd,
                    &GateResolveReq {
                        gate_id: gate_id.clone(),
                        actor: "web-operator".to_owned(),
                        decision: decision.clone(),
                        note,
                    },
                ) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_gate_resolve",
                            &session.role,
                            &format!("{} -> {}", resp.gate.id, decision),
                            "OK",
                        );
                        (
                            "alert-ok",
                            format!(
                                "Gate '{}' resolved (conflict={}).",
                                resp.gate.id, resp.conflict
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_gate_resolve",
                            &session.role,
                            &gate_id,
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/pair/create") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_pair_create",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can pair devices.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let surface = form
                .get("surface")
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|| "tv".to_owned());
            let ttl_secs = form
                .get("ttl_secs")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| s.parse::<u32>().ok());
            let notice_res = match &cfg.state_dir {
                Some(sd) => match create_daemon_pair(sd, &PairCreateReq { surface, ttl_secs }) {
                    Ok(pair) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_pair_create",
                            &session.role,
                            &pair.surface,
                            "OK",
                        );
                        (
                            "alert-ok",
                            format!(
                                "One-time {} pairing ticket (not saved): {}",
                                pair.surface, pair.ticket_code
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_pair_create",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/pair/revoke") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_pair_revoke",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can revoke devices.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let device_id = form
                .get("device_id")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let notice_res = match &cfg.state_dir {
                Some(sd) => match revoke_daemon_pair(
                    sd,
                    &PairRevokeReq {
                        device_id: device_id.clone(),
                    },
                ) {
                    Ok(()) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_pair_revoke",
                            &session.role,
                            &device_id,
                            "OK",
                        );
                        ("alert-ok", format!("Paired device '{device_id}' revoked."))
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_pair_revoke",
                            &session.role,
                            &device_id,
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/identity/device/add") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_device_add",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can enroll identity devices.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let raw_hex = form.get("node_id_hex").map(String::as_str).unwrap_or("");
            let raw_label = form.get("device_label").map(String::as_str).unwrap_or("");
            let raw_surface = form
                .get("surface_kind")
                .map(String::as_str)
                .unwrap_or("desktop");
            let notice_res = match (
                validate_identity_hex_64(raw_hex, "node_id_hex"),
                validate_identity_label(raw_label, "device_label", 64),
                parse_identity_surface_kind(raw_surface),
            ) {
                (Ok(node_id_hex), Ok(device_label), Ok(surface_kind)) => match &cfg.state_dir {
                    Some(sd) => match add_daemon_identity_device(
                        sd,
                        &srx_proto::IdDeviceAddReq {
                            node_id_hex,
                            device_label,
                            surface_kind,
                            vault_mask: None,
                        },
                    ) {
                        Ok(resp) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_device_add",
                                &session.role,
                                "form",
                                "OK",
                            );
                            (
                                "alert-ok",
                                format!("Enrolled device '{}'.", resp.device.device_label),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_device_add",
                                &session.role,
                                "form",
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    },
                    None => (
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    ),
                },
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_device_add",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/identity/device/revoke") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_device_revoke",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can revoke identity devices.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let raw_hex = form.get("node_id_hex").map(String::as_str).unwrap_or("");
            let notice_res = match validate_identity_hex_64(raw_hex, "node_id_hex") {
                Ok(node_id_hex) => match &cfg.state_dir {
                    Some(sd) => match revoke_daemon_identity_device(
                        sd,
                        &srx_proto::IdDeviceRevokeReq {
                            node_id_hex,
                            reason: Some("revoked-from-web".to_owned()),
                        },
                    ) {
                        Ok(resp) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_device_revoke",
                                &session.role,
                                "form",
                                "OK",
                            );
                            let short =
                                &resp.revoked_node_id_hex[..resp.revoked_node_id_hex.len().min(12)];
                            ("alert-ok", format!("Revoked identity device {short}."))
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_device_revoke",
                                &session.role,
                                "form",
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    },
                    None => (
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    ),
                },
                Err(e) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_device_revoke",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/identity/link-tv") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_link_tv",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can link TV devices.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let raw_code = form.get("pairing_code").map(String::as_str).unwrap_or("");
            let raw_label = form.get("device_label").map(String::as_str).unwrap_or("");
            let notice_res = match (
                validate_identity_label(raw_code, "pairing_code", 64),
                validate_identity_label(raw_label, "device_label", 64),
            ) {
                (Ok(pairing_code), Ok(device_label)) => match &cfg.state_dir {
                    Some(sd) => match link_daemon_identity_tv(
                        sd,
                        &srx_proto::IdLinkTvReq {
                            pairing_code,
                            device_label,
                            tv_node_id_hex: None,
                        },
                    ) {
                        Ok(resp) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_link_tv",
                                &session.role,
                                "form",
                                "OK",
                            );
                            let short = &resp.tv_node_id_hex[..resp.tv_node_id_hex.len().min(12)];
                            (
                                "alert-ok",
                                format!(
                                    "Linked read-only TV {short} (vault_mask={}).",
                                    resp.vault_mask
                                ),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_link_tv",
                                &session.role,
                                "form",
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    },
                    None => (
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    ),
                },
                (Err(e), _) | (_, Err(e)) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_link_tv",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/identity/federation/revoke") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_federation_revoke",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can revoke federation bindings.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let raw_hex = form
                .get("attestation_id_hex")
                .map(String::as_str)
                .unwrap_or("");
            let notice_res = match validate_identity_hex_64(raw_hex, "attestation_id_hex") {
                Ok(attestation_id_hex) => match &cfg.state_dir {
                    Some(sd) => match revoke_daemon_identity_federation(
                        sd,
                        &srx_proto::IdFederationRevokeReq { attestation_id_hex },
                    ) {
                        Ok(resp) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_federation_revoke",
                                &session.role,
                                "form",
                                "OK",
                            );
                            let short =
                                &resp.attestation_id_hex[..resp.attestation_id_hex.len().min(12)];
                            (
                                "alert-ok",
                                format!(
                                    "Revoked federation binding {short} (revoked={}).",
                                    resp.revoked
                                ),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_identity_federation_revoke",
                                &session.role,
                                "form",
                                "DENY",
                            );
                            ("alert-bad", e.to_string())
                        }
                    },
                    None => (
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    ),
                },
                Err(e) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_federation_revoke",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/verify/self-test") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_verify_self_test",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can run verify self-test.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let notice_res = match &cfg.state_dir {
                Some(sd) => match run_daemon_verify_self_test(sd) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_verify_self_test",
                            &session.role,
                            if resp.ok { "pass" } else { "fail" },
                            if resp.ok { "OK" } else { "DENY" },
                        );
                        (
                            if resp.ok { "alert-ok" } else { "alert-bad" },
                            format!(
                                "Verify self-test ({} ms): {}",
                                resp.elapsed_ms, resp.summary
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_verify_self_test",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/mcp/probe") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_probe",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can run MCP probes.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let notice_res = match &cfg.state_dir {
                Some(sd) => match run_daemon_mcp_probe(sd, &McpProbeReq::default()) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_mcp_probe",
                            &session.role,
                            if resp.ok { "pass" } else { "fail" },
                            if resp.ok { "OK" } else { "DENY" },
                        );
                        (
                            if resp.ok { "alert-ok" } else { "alert-warn" },
                            format!("MCP probe: {}", resp.summary),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_mcp_probe",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/mcp/grant") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_grant",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can grant MCP tools.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form
                .get("session_id")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "web-session".to_owned());
            let server_id = form.get("server_id").cloned().unwrap_or_default();
            let tool_name = form.get("tool_name").cloned().unwrap_or_default();
            let max_risk = form
                .get("max_risk")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(parse_web_action_risk)
                .transpose();
            let ttl_secs = form
                .get("ttl_secs")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    s.parse::<u64>()
                        .map_err(|_| WebError::BadRequest("Invalid ttl_secs.".to_owned()))
                })
                .transpose();
            let res = max_risk.and_then(|risk| {
                ttl_secs.and_then(|ttl| {
                    let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                        WebError::BadRequest("No --state-dir configured.".to_owned())
                    })?;
                    grant_daemon_mcp_tool(
                        sd,
                        &McpGrantReq {
                            session_id,
                            server_id,
                            tool_name,
                            max_risk: risk,
                            ttl_secs: ttl,
                        },
                    )
                })
            });
            let notice_res = match res {
                Ok(g) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_grant",
                        &session.role,
                        "form",
                        "OK",
                    );
                    (
                        "alert-ok",
                        format!(
                            "Granted {}/{} to {}",
                            g.server_id, g.tool_name, g.session_id
                        ),
                    )
                }
                Err(e) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_grant",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/mcp/revoke") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_revoke",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can revoke MCP grants.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form.get("session_id").cloned().unwrap_or_default();
            let server_id = form
                .get("server_id")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let tool_name = form
                .get("tool_name")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let res = cfg
                .state_dir
                .as_deref()
                .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))
                .and_then(|sd| {
                    revoke_daemon_mcp_tool(
                        sd,
                        &McpRevokeReq {
                            session_id,
                            server_id,
                            tool_name,
                        },
                    )
                });
            let notice_res = match res {
                Ok(r) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_revoke",
                        &session.role,
                        "form",
                        "OK",
                    );
                    (
                        "alert-ok",
                        format!(
                            "Revoked {} grant(s); {} remaining",
                            r.revoked_count, r.remaining_grants
                        ),
                    )
                }
                Err(e) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_revoke",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/mcp/call") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_call",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can call MCP tools.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form.get("session_id").cloned().unwrap_or_default();
            let server_id = form.get("server_id").cloned().unwrap_or_default();
            let tool_name = form.get("tool_name").cloned().unwrap_or_default();
            let arguments_json = form
                .get("arguments_json")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| Some("{}".to_owned()));
            let agent_mode = form
                .get("agent_mode")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let res = cfg
                .state_dir
                .as_deref()
                .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))
                .and_then(|sd| {
                    call_daemon_mcp_tool(
                        sd,
                        &McpCallReq {
                            session_id,
                            server_id,
                            tool_name,
                            arguments_json,
                            agent_mode,
                            action_risk: None,
                            tainted_by_untrusted_read: false,
                            action_consumes_tainted_input: false,
                            human_approved: false,
                            expected_schema_digest_hex: None,
                        },
                    )
                });
            let notice_res = match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_call",
                        &session.role,
                        if resp.ok { "pass" } else { "fail" },
                        if resp.ok { "OK" } else { "DENY" },
                    );
                    (
                        if resp.ok { "alert-ok" } else { "alert-warn" },
                        format!(
                            "MCP call {}/{} ok={} verdict={} redacted={}: {}",
                            resp.server_id,
                            resp.tool_name,
                            resp.ok,
                            resp.policy_verdict,
                            resp.redacted_secrets,
                            resp.result_json
                        ),
                    )
                }
                Err(e) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_call",
                        &session.role,
                        "form",
                        "DENY",
                    );
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/relay/probe") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_relay_probe",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can run relay probes.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let notice_res = match &cfg.state_dir {
                Some(sd) => match run_daemon_relay_probe(sd) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_relay_probe",
                            &session.role,
                            if resp.ok { "pass" } else { "fail" },
                            if resp.ok { "OK" } else { "DENY" },
                        );
                        (
                            if resp.ok { "alert-ok" } else { "alert-bad" },
                            format!("Relay probe ({:?}): {}", resp.egress_tier, resp.summary),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_relay_probe",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/swarm/work") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_swarm_work",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can dispatch /work waves.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let epic_key = form
                .get("epic_key")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "e-web".to_owned());
            let task_key = form
                .get("task_key")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "t-web".to_owned());
            let verify_cmd = form
                .get("verify_cmd")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let dry_run = matches!(
                form.get("dry_run").map(String::as_str),
                Some("1" | "true" | "on")
            );
            let work_req = WorkDispatchRequest {
                manifest: WorkDispatchManifest {
                    epic_key,
                    tasks: vec![WorkTaskSpec {
                        key: task_key,
                        depends_on: Vec::new(),
                        owned_globs: Vec::new(),
                        verify_cmd,
                    }],
                    max_concurrency: 1,
                    budget_micro_usd: 500_000,
                },
                dry_run,
                preset: None,
            };
            let notice_res = match &cfg.state_dir {
                Some(sd) => match dispatch_daemon_work(sd, &work_req) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_swarm_work",
                            &session.role,
                            if resp.valid { "pass" } else { "fail" },
                            if resp.valid { "OK" } else { "DENY" },
                        );
                        (
                            if resp.valid && resp.error.is_none() {
                                "alert-ok"
                            } else {
                                "alert-bad"
                            },
                            format!(
                                "Work valid={} dry_run={} waves={} tasks={}/{}",
                                resp.valid,
                                resp.dry_run,
                                resp.waves.len(),
                                resp.task_results.iter().filter(|r| r.passed).count(),
                                resp.task_results.len()
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_swarm_work",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/swarm/loop") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_swarm_loop",
                    &session.role,
                    "form",
                    "DENY",
                );
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can start /loop runs.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let task_key = form
                .get("task_key")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "t-loop".to_owned());
            let verify_cmd = form
                .get("verify_cmd")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let max_generations = form
                .get("max_generations")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(5);
            let dry_run = matches!(
                form.get("dry_run").map(String::as_str),
                Some("1" | "true" | "on")
            );
            let loop_req = LoopStartRequest {
                task_key,
                config: LoopConfigDto {
                    verify_cmd,
                    max_generations,
                    max_attempts_per_generation: 3,
                    max_stalls: 3,
                    task_usd_cap_micros: 500_000,
                },
                dry_run,
                preset: None,
            };
            let notice_res = match &cfg.state_dir {
                Some(sd) => match start_daemon_loop(sd, &loop_req) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_swarm_loop",
                            &session.role,
                            if resp.accepted { "pass" } else { "fail" },
                            if resp.accepted { "OK" } else { "DENY" },
                        );
                        (
                            if resp.accepted {
                                "alert-ok"
                            } else {
                                "alert-bad"
                            },
                            format!(
                                "Loop accepted={} status={} converged={} ticks={}",
                                resp.accepted, resp.status, resp.converged, resp.ticks_executed
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_swarm_loop",
                            &session.role,
                            "form",
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/plan/mutate") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "daemon_plan", &session.role, "form", "DENY");
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can mutate plan tasks.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let op_kind = form.get("op").map(String::as_str).unwrap_or("");
            let key = form.get("key").map(String::as_str).unwrap_or("").to_owned();
            let title = form
                .get("title")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let status = form
                .get("status")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let priority = form
                .get("priority")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let blocker_key = form
                .get("blocker_key")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let parsed_op = match op_kind {
                "create_task" => Ok(PlanMutationOp::CreateTask {
                    key: key.clone(),
                    title,
                    kind: None,
                    status: None,
                    priority,
                    epic: None,
                    depends_on: Vec::new(),
                    labels: Vec::new(),
                }),
                "set_status" => Ok(PlanMutationOp::SetStatus {
                    key: key.clone(),
                    status,
                    expected_blake3_hex: None,
                }),
                "add_dep" => Ok(PlanMutationOp::AddDep {
                    key: key.clone(),
                    blocker_key,
                    expected_blake3_hex: None,
                }),
                "remove_dep" => Ok(PlanMutationOp::RemoveDep {
                    key: key.clone(),
                    blocker_key,
                    expected_blake3_hex: None,
                }),
                other => Err(WebError::BadRequest(format!(
                    "Invalid plan mutation op '{other}'."
                ))),
            };
            let notice_res = match (&cfg.state_dir, parsed_op) {
                (Some(sd), Ok(op)) => match mutate_daemon_plan(sd, &op) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_plan",
                            &session.role,
                            &format!("{op_kind}:{}", resp.item.key),
                            "OK",
                        );
                        (
                            "alert-ok",
                            format!(
                                "Plan task {} updated ({}).",
                                resp.item.key, resp.item.status
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_plan",
                            &session.role,
                            &format!("{op_kind}:{key}"),
                            "DENY",
                        );
                        ("alert-bad", e.to_string())
                    }
                },
                (None, _) => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
                (_, Err(e)) => {
                    record_audit(auth, now_ns, "daemon_plan", &session.role, op_kind, "DENY");
                    ("alert-bad", e.to_string())
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree-diff") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let wt_id = form
                .get("worktree_id")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let (wt_diff, notice_res) = match &cfg.state_dir {
                Some(sd) => match fetch_daemon_worktree_diff(
                    sd,
                    &WorktreeDiffReq {
                        id: wt_id.clone(),
                        cached: false,
                    },
                ) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_wt_diff",
                            &session.role,
                            &resp.worktree_id,
                            "OK",
                        );
                        (Some(resp), None)
                    }
                    Err(e) => {
                        record_audit(
                            auth,
                            now_ns,
                            "daemon_wt_diff",
                            &session.role,
                            &wt_id,
                            "DENY",
                        );
                        (None, Some(("alert-bad", e.to_string())))
                    }
                },
                None => (
                    None,
                    Some((
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    )),
                ),
            };
            let notice = notice_res.as_ref().map(|(c, m)| (*c, m.as_str()));
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                wt_diff.as_ref(),
                "",
                false,
                &[],
                &probe,
                None,
                None,
                notice,
            )
        }
        ("POST", "/workspace/daemon/session/spawn") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "pty_spawn", &session.role, "form", "DENY");
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can spawn PTY sessions.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let program = form
                .get("program")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let cwd = cfg.workspace_dir.as_ref().map(|p| p.display().to_string());
            let (read_resp, notice_res) = match &cfg.state_dir {
                Some(sd) => match spawn_daemon_session(
                    sd,
                    &SessionSpawnReq {
                        worktree_id: None,
                        cwd,
                        program,
                        args: Vec::new(),
                        cols: Some(120),
                        rows: Some(32),
                    },
                ) {
                    Ok(info) => {
                        record_audit(
                            auth,
                            now_ns,
                            "pty_spawn",
                            &session.role,
                            &info.session_id,
                            "OK",
                        );
                        let sr = read_daemon_session(
                            sd,
                            &SessionReadReq {
                                session_id: info.session_id.clone(),
                                after_seq: 0,
                                max_bytes: Some(16_384),
                            },
                        )
                        .ok()
                        .map(|mut r| {
                            r.data_utf8 = sanitize_terminal_output(&r.data_utf8);
                            r
                        });
                        (
                            sr,
                            (
                                "alert-ok",
                                format!(
                                    "Spawned PTY session {} (pid {}).",
                                    info.session_id, info.pid
                                ),
                            ),
                        )
                    }
                    Err(e) => {
                        record_audit(auth, now_ns, "pty_spawn", &session.role, "form", "DENY");
                        (None, ("alert-bad", e.to_string()))
                    }
                },
                None => (
                    None,
                    (
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    ),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                read_resp.as_ref(),
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/session/read") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form
                .get("session_id")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let (read_resp, notice_res) = match &cfg.state_dir {
                Some(sd) => match read_daemon_session(
                    sd,
                    &SessionReadReq {
                        session_id: session_id.clone(),
                        after_seq: 0,
                        max_bytes: Some(16_384),
                    },
                ) {
                    Ok(mut sr) => {
                        sr.data_utf8 = sanitize_terminal_output(&sr.data_utf8);
                        record_audit(
                            auth,
                            now_ns,
                            "pty_read",
                            &session.role,
                            &sr.session_id,
                            "OK",
                        );
                        (Some(sr), None)
                    }
                    Err(e) => {
                        record_audit(auth, now_ns, "pty_read", &session.role, &session_id, "DENY");
                        (None, Some(("alert-bad", e.to_string())))
                    }
                },
                None => (
                    None,
                    Some((
                        "alert-warn",
                        "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                    )),
                ),
            };
            let notice = notice_res.as_ref().map(|(c, m)| (*c, m.as_str()));
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                read_resp.as_ref(),
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                notice,
            )
        }
        ("POST", "/workspace/daemon/session/write") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "pty_write", &session.role, "form", "DENY");
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden("Only Operator sessions can write to PTYs.".to_owned()),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form
                .get("session_id")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let mut cmd = form
                .get("command")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            if !cmd.ends_with('\n') && cmd.len() < MAX_PTY_WRITE_BYTES {
                cmd.push('\n');
            }
            let invalid_cmd = if cmd.contains('\0') {
                Some("Invalid PTY write payload: NUL bytes are forbidden.")
            } else if cmd.len() > MAX_PTY_WRITE_BYTES {
                Some("Invalid PTY write payload: command exceeds maximum byte cap.")
            } else {
                None
            };
            let (read_resp, notice_res) = if let Some(msg) = invalid_cmd {
                record_audit(
                    auth,
                    now_ns,
                    "pty_write",
                    &session.role,
                    &session_id,
                    "DENY",
                );
                (None, ("alert-bad", msg.to_owned()))
            } else {
                match &cfg.state_dir {
                    Some(sd) => match write_daemon_session(
                        sd,
                        &SessionWriteReq {
                            session_id: session_id.clone(),
                            data_utf8: cmd,
                        },
                    ) {
                        Ok(()) => {
                            record_audit(
                                auth,
                                now_ns,
                                "pty_write",
                                &session.role,
                                &session_id,
                                "OK",
                            );
                            thread::sleep(Duration::from_millis(80));
                            let sr = read_daemon_session(
                                sd,
                                &SessionReadReq {
                                    session_id: session_id.clone(),
                                    after_seq: 0,
                                    max_bytes: Some(16_384),
                                },
                            )
                            .ok()
                            .map(|mut r| {
                                r.data_utf8 = sanitize_terminal_output(&r.data_utf8);
                                r
                            });
                            (
                                sr,
                                ("alert-ok", format!("Sent command to PTY {session_id}.")),
                            )
                        }
                        Err(e) => {
                            record_audit(
                                auth,
                                now_ns,
                                "pty_write",
                                &session.role,
                                &session_id,
                                "DENY",
                            );
                            (None, ("alert-bad", e.to_string()))
                        }
                    },
                    None => (
                        None,
                        (
                            "alert-warn",
                            "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                        ),
                    ),
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                read_resp.as_ref(),
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/daemon/session/kill") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "pty_kill", &session.role, "form", "DENY");
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Forbidden(
                        "Only Operator sessions can kill PTY sessions.".to_owned(),
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form
                .get("session_id")
                .map(String::as_str)
                .unwrap_or("")
                .to_owned();
            let notice_res = match &cfg.state_dir {
                Some(sd) => match kill_daemon_session(
                    sd,
                    &SessionKillReq {
                        session_id: session_id.clone(),
                    },
                ) {
                    Ok(()) => {
                        record_audit(auth, now_ns, "pty_kill", &session.role, &session_id, "OK");
                        ("alert-ok", format!("Killed PTY session {session_id}."))
                    }
                    Err(e) => {
                        record_audit(auth, now_ns, "pty_kill", &session.role, &session_id, "DENY");
                        ("alert-bad", e.to_string())
                    }
                },
                None => (
                    "alert-warn",
                    "Standalone mode: pass --state-dir to bridge srxd.".to_owned(),
                ),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice_res.0, &notice_res.1)),
            )
        }
        ("POST", "/workspace/policy") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput {
                action: form
                    .get("action")
                    .cloned()
                    .unwrap_or_else(|| "ReadFile".to_owned()),
                resource_id: form
                    .get("resource_id")
                    .cloned()
                    .unwrap_or_else(|| ".git/config".to_owned()),
                autonomy: form
                    .get("autonomy")
                    .cloned()
                    .unwrap_or_else(|| "PairXp".to_owned()),
                sandbox: form
                    .get("sandbox")
                    .cloned()
                    .unwrap_or_else(|| "Tier2OsSandbox".to_owned()),
                tainted: form.contains_key("tainted"),
                human_approved: form.contains_key("human_approved"),
            };
            match eval_cedar_probe(
                &probe.action,
                &probe.resource_id,
                parse_autonomy(&probe.autonomy),
                parse_sandbox(&probe.sandbox),
                cfg.egress,
                probe.tainted,
                probe.human_approved,
            ) {
                Ok(dec) => {
                    let summary = format!("{} on {}", probe.action, probe.resource_id);
                    let verdict = if dec.cedar_allow && !dec.cedar_forbid {
                        "PERMIT"
                    } else {
                        "FORBID"
                    };
                    record_audit(
                        auth,
                        now_ns,
                        "policy_check",
                        &session.role,
                        &summary,
                        verdict,
                    );
                    render_ws_html(
                        cfg,
                        auth,
                        now_ns,
                        &session,
                        dir,
                        &entries,
                        None,
                        None,
                        None,
                        None,
                        None,
                        "",
                        false,
                        &[],
                        &probe,
                        Some((&summary, &dec)),
                        None,
                        None,
                    )
                }
                Err(err) => HttpResponse::err_html(cfg.egress, &err),
            }
        }
        ("POST", "/workspace/invite") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Session expired or logged out.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let role = parse_peer_role(form.get("role").map(String::as_str).unwrap_or("Observer"));
            let res = auth
                .lock()
                .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))
                .and_then(|mut a| a.mint_slug_for_session(token, role, 60, now_ns));
            let probe = PolicyProbeInput::default();
            match res {
                Ok((slug, exp)) => {
                    record_audit(
                        auth,
                        now_ns,
                        "invite_mint",
                        &session.role,
                        &format!("{role:?}"),
                        "OK",
                    );
                    render_ws_html(
                        cfg,
                        auth,
                        now_ns,
                        &session,
                        dir,
                        &entries,
                        None,
                        None,
                        None,
                        None,
                        None,
                        "",
                        false,
                        &[],
                        &probe,
                        None,
                        Some((&slug, exp)),
                        Some(("alert-ok", "Minted single-use /r/<slug> invite (60 s TTL).")),
                    )
                }
                Err(err) => {
                    let msg = err.to_string();
                    render_ws_html(
                        cfg,
                        auth,
                        now_ns,
                        &session,
                        dir,
                        &entries,
                        None,
                        None,
                        None,
                        None,
                        None,
                        "",
                        false,
                        &[],
                        &probe,
                        None,
                        None,
                        Some(("alert-bad", &msg)),
                    )
                }
            }
        }
        ("POST", "/workspace/appearance") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::err_html(
                    cfg.egress,
                    &WebError::Unauthorized("Missing session token.".to_owned()),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let active_view = form
                .get("active_view")
                .map(String::as_str)
                .filter(|v| {
                    matches!(
                        *v,
                        "workbench"
                            | "threads"
                            | "workflows"
                            | "diff"
                            | "control"
                            | "plugins"
                            | "settings"
                            | "all"
                    )
                })
                .unwrap_or("threads");
            let theme_slug = form
                .get("theme_slug")
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let ui_density = match form
                .get("ui_density")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => match parse_ui_density(raw) {
                    Ok(d) => Some(d),
                    Err(err) => {
                        record_audit(
                            auth,
                            now_ns,
                            "appearance_update",
                            "Session",
                            "invalid_density",
                            "DENY",
                        );
                        return HttpResponse::err_html(cfg.egress, &err);
                    }
                },
                None => None,
            };
            let morph_profile = form
                .get("morph_profile")
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let cvd_safe = if form.contains_key("appearance_form") || form.contains_key("cvd_safe")
            {
                Some(matches!(
                    form.get("cvd_safe").map(String::as_str),
                    Some("1" | "true" | "on")
                ))
            } else {
                None
            };
            let res = auth
                .lock()
                .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))
                .and_then(|mut a| {
                    a.update_appearance(
                        token,
                        now_ns,
                        theme_slug,
                        cvd_safe,
                        ui_density,
                        morph_profile,
                    )
                });
            let session = match res {
                Ok(s) => s,
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "appearance_update",
                        "Session",
                        "rejected",
                        "DENY",
                    );
                    return HttpResponse::err_html(cfg.egress, &err);
                }
            };
            record_audit(
                auth,
                now_ns,
                "appearance_update",
                &session.role,
                &format!(
                    "theme={} density={} cvd={} morph={}",
                    session.theme_slug,
                    session.ui_density.as_str(),
                    session.cvd_safe,
                    session.morph_profile
                ),
                "OK",
            );
            if is_loopback_bind(&cfg.bind)
                && let Some(path) = cfg.surface_config_path.as_deref()
            {
                let (pref, pct) = if session.morph_profile == "auto" {
                    (srx_kit::SurfaceProfilePref::Auto, 100)
                } else if let Some(p) =
                    srx_proto::FidelityProfile::parse_str(&session.morph_profile)
                {
                    (srx_kit::SurfaceProfilePref::Fixed(p), p.default_level_pct())
                } else {
                    (srx_kit::SurfaceProfilePref::Auto, 100)
                };
                let _ = srx_kit::write_user_surface_config(
                    path,
                    srx_kit::UserSurfaceConfig {
                        profile: Some(pref),
                        level_pct: Some(pct),
                        backdrop_mode: None,
                        density: Some(session.ui_density),
                    },
                );
                if let Ok(mut a) = auth.lock() {
                    a.seed_surface_defaults(session.ui_density, session.morph_profile.clone());
                }
            }
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            render_ws_html_for_view(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                active_view,
                Some(("alert-ok", "Appearance saved to session.")),
            )
        }
        ("POST", "/workspace/revoke-all") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let res = auth
                .lock()
                .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))
                .and_then(|mut a| {
                    let count = a.revoke_all_for_operator(token, now_ns)?;
                    Ok((count, a.host_node_id_hex()))
                });
            let (revoked, node_hex) = match res {
                Ok(pair) => {
                    record_audit(
                        auth,
                        now_ns,
                        "revoke_all",
                        "Operator",
                        &format!("{} session(s)", pair.0),
                        "OK",
                    );
                    pair
                }
                Err(err) => return HttpResponse::err_html(cfg.egress, &err),
            };
            let msg = format!("Revoked {revoked} session(s) and zeroized all ephemeral keys.");
            HttpResponse::html(
                200,
                render_pairing_page(
                    cfg.egress,
                    loopback,
                    &node_hex,
                    Some(("alert-ok", &msg)),
                    cfg.relay_urls.len(),
                ),
            )
        }
        ("POST", "/logout") => {
            let form = parse_form(&req.body);
            let token = form.get("session_token").map(String::as_str).unwrap_or("");
            let node_hex = if let Ok(mut a) = auth.lock() {
                if a.logout(token) {
                    a.record_audit(now_ns, "logout", "Session", "/logout", "OK");
                }
                a.host_node_id_hex()
            } else {
                String::new()
            };
            HttpResponse::html(
                200,
                render_pairing_page(
                    cfg.egress,
                    loopback,
                    &node_hex,
                    Some(("alert-ok", "Session revoked and ephemeral key zeroized.")),
                    cfg.relay_urls.len(),
                ),
            )
        }
        ("POST", "/api/v1/pair/mint") => {
            if !loopback || !peer_loopback {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Mint API restricted to loopback.".to_owned(),
                ));
            }
            let res = auth
                .lock()
                .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))
                .and_then(|mut a| {
                    let ticket = a.mint_ticket(60, None, now_ns)?;
                    let slug = a.register_slug(ticket.clone(), now_ns)?;
                    Ok((ticket, slug))
                });
            match res {
                Ok((ticket, slug)) => HttpResponse::json(
                    200,
                    json!({
                        "ticket": ticket,
                        "slug": slug,
                        "handoff_path": format!("/r/{slug}"),
                    }),
                ),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/pair/claim") => {
            #[derive(Deserialize)]
            struct ClaimBody {
                ticket: PairingTicket,
                #[serde(default)]
                expected_sas: Option<String>,
            }
            let parsed: Result<ClaimBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::PairingTicketRejected(format!("Invalid claim JSON: {e}")));
            let res = parsed.and_then(|payload| {
                let mut a = auth
                    .lock()
                    .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))?;
                a.claim_ticket(
                    &payload.ticket,
                    &client_ip,
                    payload.expected_sas.as_deref(),
                    now_ns,
                )
            });
            match res {
                Ok(summary) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pair_claim",
                        &summary.role,
                        "/api/v1/pair/claim",
                        "OK",
                    );
                    HttpResponse::json(200, json!(summary))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/media/blob") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(path) = req
                .query
                .get("path")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required 'path' query parameter.".to_owned(),
                ));
            };
            let media_res = cfg
                .workspace_dir
                .as_deref()
                .ok_or_else(|| WebError::Forbidden("No workspace directory set.".to_owned()))
                .and_then(|root| read_workspace_media_blob(root, path, cfg.egress));
            match media_res {
                Ok(blob) => {
                    record_audit(
                        auth,
                        now_ns,
                        "media_blob_read",
                        &session.role,
                        &blob.rel_path,
                        "OK",
                    );
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: blob.content_type,
                        headers: vec![
                            ("Content-Security-Policy", "sandbox".to_owned()),
                            ("X-Content-Type-Options", "nosniff".to_owned()),
                            ("X-Frame-Options", "DENY".to_owned()),
                            ("Referrer-Policy", "no-referrer".to_owned()),
                            ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
                            ("Cache-Control", "no-store".to_owned()),
                            ("Content-Disposition", "inline".to_owned()),
                        ],
                        body: blob.bytes,
                    }
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "media_blob_read",
                        &session.role,
                        "media_blob",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/workspace/tree") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let dir = req.query.get("dir").map(String::as_str).unwrap_or("");
            match load_dir_entries(cfg, dir) {
                Ok(entries) => HttpResponse::json(200, json!({ "dir": dir, "entries": entries })),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/workspace/file") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            #[derive(Deserialize)]
            struct FileBody {
                path: String,
            }
            let parsed: Result<FileBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid file JSON: {e}")));
            match parsed.and_then(|fb| {
                let root = cfg
                    .workspace_dir
                    .as_deref()
                    .ok_or_else(|| WebError::Forbidden("No workspace directory set.".to_owned()))?;
                read_workspace_file(root, &fb.path, cfg.egress)
            }) {
                Ok(fv) => {
                    record_audit(auth, now_ns, "file_read", &session.role, &fv.rel_path, "OK");
                    HttpResponse::json(200, json!(fv))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "file_read", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/workspace/diff") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            #[derive(Deserialize)]
            struct DiffBody {
                path_a: String,
                path_b: String,
            }
            let parsed: Result<DiffBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid diff JSON: {e}")));
            match parsed.and_then(|db| {
                let root = cfg
                    .workspace_dir
                    .as_deref()
                    .ok_or_else(|| WebError::Forbidden("No workspace directory set.".to_owned()))?;
                diff_workspace_files(root, &db.path_a, &db.path_b, cfg.egress)
            }) {
                Ok(dv) => {
                    record_audit(
                        auth,
                        now_ns,
                        "file_diff",
                        &session.role,
                        &format!("{} vs {}", dv.path_a, dv.path_b),
                        "OK",
                    );
                    HttpResponse::json(200, json!(dv))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "file_diff", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/workspace/search") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            #[derive(Deserialize)]
            struct SearchBody {
                query: String,
                #[serde(default)]
                scope: Option<String>,
            }
            let parsed: Result<SearchBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid search JSON: {e}")));
            match parsed.and_then(|sb| {
                let root = cfg
                    .workspace_dir
                    .as_deref()
                    .ok_or_else(|| WebError::Forbidden("No workspace directory set.".to_owned()))?;
                let scope_rel = sb.scope.as_deref().unwrap_or("");
                let hits = search_workspace_files_scoped(root, scope_rel, &sb.query, cfg.egress)?;
                Ok((sb.query, scope_rel.to_owned(), hits))
            }) {
                Ok((query, scope, hits)) => {
                    let target = if scope.is_empty() {
                        query.clone()
                    } else {
                        format!("{scope}: {query}")
                    };
                    record_audit(auth, now_ns, "search", &session.role, &target, "OK");
                    HttpResponse::json(200, json!({ "query": query, "scope": scope, "hits": hits }))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "search", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/workspace/audit") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let events = auth.lock().map(|a| a.recent_audit(32)).unwrap_or_default();
            HttpResponse::json(200, json!({ "events": events }))
        }
        ("POST", "/api/v1/outliner/status")
        | ("POST", "/api/v1/outliner/pages")
        | ("POST", "/api/v1/outliner/backlinks")
        | ("POST", "/api/v1/outliner/resolve")
        | ("POST", "/api/v1/outliner/query")
        | ("POST", "/api/v1/outliner/neighbors")
        | ("POST", "/api/v1/outliner/patch")
        | ("POST", "/api/v1/outliner/datalog")
        | ("POST", "/api/v1/outliner/srs/due")
        | ("POST", "/api/v1/outliner/srs/review")
        | ("POST", "/api/v1/outliner/graph")
        | ("POST", "/api/v1/outliner/whiteboard/load")
        | ("POST", "/api/v1/outliner/whiteboard/patch")
        | ("POST", "/api/v1/outliner/pdf/list")
        | ("POST", "/api/v1/outliner/pdf/upsert") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let role = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns).map(|s| s.role.clone()));
            let Some(role) = role else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if req.body.len() > MAX_BODY_BYTES {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Request body exceeds 64 KiB cap.".to_owned(),
                ));
            }
            let is_mutating = matches!(
                req.path.as_str(),
                "/api/v1/outliner/patch"
                    | "/api/v1/outliner/srs/review"
                    | "/api/v1/outliner/whiteboard/patch"
                    | "/api/v1/outliner/pdf/upsert"
            );
            let audit_action = match req.path.as_str() {
                "/api/v1/outliner/srs/review" => "outliner_srs_review",
                "/api/v1/outliner/whiteboard/patch" => "outliner_whiteboard_patch",
                "/api/v1/outliner/pdf/upsert" => "outliner_pdf_upsert",
                _ => "outliner_patch",
            };
            if is_mutating && role != "Operator" {
                record_audit(auth, now_ns, audit_action, &role, "api", "DENY");
                let msg = if role == "KioskViewer" {
                    "TV kiosk mode is strictly read-only (INV-SURF-10)."
                } else {
                    "Only Operator sessions can modify outliner data."
                };
                return HttpResponse::err_json(&WebError::Forbidden(msg.to_owned()));
            }
            let Some(workspace_dir) = cfg.workspace_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "No workspace directory set.".to_owned(),
                ));
            };
            let Some(state_dir) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Daemon state directory is not configured.".to_owned(),
                ));
            };
            let out: Result<serde_json::Value, WebError> = match req.path.as_str() {
                "/api/v1/outliner/status" => {
                    serde_json::from_slice::<srx_proto::GraphStatusReq>(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                        .and_then(|mut r| {
                            r.vault_root =
                                confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                            crate::daemon::query_daemon_graph_status(state_dir, &r)
                        })
                        .and_then(|v| {
                            serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                        })
                }
                "/api/v1/outliner/pages" => {
                    serde_json::from_slice::<srx_proto::GraphPageListReq>(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                        .and_then(|mut r| {
                            r.vault_root =
                                confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                            crate::daemon::list_daemon_graph_pages(state_dir, &r)
                        })
                        .and_then(|v| {
                            serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                        })
                }
                "/api/v1/outliner/backlinks" => serde_json::from_slice::<
                    srx_proto::GraphBacklinksReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::query_daemon_graph_backlinks(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/resolve" => {
                    serde_json::from_slice::<srx_proto::GraphResolveRefReq>(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                        .and_then(|mut r| {
                            r.vault_root =
                                confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                            crate::daemon::resolve_daemon_graph_ref(state_dir, &r)
                        })
                        .and_then(|v| {
                            serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                        })
                }
                "/api/v1/outliner/query" => {
                    serde_json::from_slice::<srx_proto::GraphQueryReq>(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                        .and_then(|mut r| {
                            r.vault_root =
                                confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                            crate::daemon::run_daemon_graph_query(state_dir, &r)
                        })
                        .and_then(|v| {
                            serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                        })
                }
                "/api/v1/outliner/neighbors" => serde_json::from_slice::<
                    srx_proto::GraphNeighborsReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::query_daemon_graph_neighbors(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/datalog" => serde_json::from_slice::<
                    srx_proto::GraphDatalogQueryReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::run_daemon_datalog_query(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/srs/due" => {
                    serde_json::from_slice::<srx_proto::SrsDueListReq>(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                        .and_then(|mut r| {
                            r.vault_root =
                                confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                            crate::daemon::list_daemon_srs_due(state_dir, &r)
                        })
                        .and_then(|v| {
                            serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                        })
                }
                "/api/v1/outliner/srs/review" => serde_json::from_slice::<
                    srx_proto::SrsRecordReviewReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::record_daemon_srs_review(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/graph" => {
                    serde_json::from_slice::<srx_proto::GraphForceLayoutReq>(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                        .and_then(|mut r| {
                            r.vault_root =
                                confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                            crate::daemon::compute_daemon_graph_layout(state_dir, &r)
                        })
                        .and_then(|v| {
                            serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                        })
                }
                "/api/v1/outliner/whiteboard/load" => serde_json::from_slice::<
                    srx_proto::WhiteboardLoadReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::load_daemon_whiteboard(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/whiteboard/patch" => serde_json::from_slice::<
                    srx_proto::WhiteboardPatchReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::patch_daemon_whiteboard(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/pdf/list" => serde_json::from_slice::<
                    srx_proto::PdfAnnotationListReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::list_daemon_pdf_annotations(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                "/api/v1/outliner/pdf/upsert" => serde_json::from_slice::<
                    srx_proto::PdfAnnotationUpsertReq,
                >(&req.body)
                .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                .and_then(|mut r| {
                    r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                    crate::daemon::upsert_daemon_pdf_annotations(state_dir, &r)
                })
                .and_then(|v| {
                    serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                }),
                _ => serde_json::from_slice::<srx_proto::OutlinerPatchFileReq>(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("invalid JSON: {e}")))
                    .and_then(|mut r| {
                        if !srx_policy::is_safe_vault_rel_path(&r.rel_path) {
                            return Err(WebError::BadRequest(
                                "Unsafe outliner rel_path rejected.".to_owned(),
                            ));
                        }
                        r.vault_root = confine_outliner_vault_root(workspace_dir, &r.vault_root)?;
                        crate::daemon::patch_daemon_outliner_file(state_dir, &r)
                    })
                    .and_then(|v| {
                        serde_json::to_value(v).map_err(|e| WebError::BadRequest(e.to_string()))
                    }),
            };
            match out {
                Ok(val) => {
                    if is_mutating {
                        record_audit(auth, now_ns, audit_action, &role, "api", "OK");
                    }
                    HttpResponse::json(200, val)
                }
                Err(err) => {
                    if is_mutating {
                        record_audit(auth, now_ns, audit_action, &role, "api", "DENY");
                    }
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/outliner/asset") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let path = req.query.get("path").map(String::as_str).unwrap_or("");
            if !srx_policy::is_safe_vault_rel_path(path) {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Unsafe vault asset path rejected.".to_owned(),
                ));
            }
            let lower = path.trim().to_ascii_lowercase();
            if lower.ends_with(".svg") || lower.ends_with(".svgz") {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "SVG embeds are disabled in v0.1.0 outliner.".to_owned(),
                ));
            }
            if !(lower.ends_with(".png")
                || lower.ends_with(".jpg")
                || lower.ends_with(".jpeg")
                || lower.ends_with(".webp"))
            {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Unsupported outliner asset extension.".to_owned(),
                ));
            }
            let res = cfg
                .workspace_dir
                .as_deref()
                .ok_or_else(|| WebError::Forbidden("No workspace directory set.".to_owned()))
                .and_then(|root| {
                    let blob = read_workspace_media_blob(root, path, cfg.egress)?;
                    let mime = crate::outliner::validate_web_outliner_asset(path, &blob.bytes)?;
                    Ok((mime, blob.bytes))
                });
            match res {
                Ok((mime, bytes)) => HttpResponse {
                    status: 200,
                    reason: "OK",
                    content_type: mime,
                    headers: vec![
                        ("Content-Security-Policy", "sandbox".to_owned()),
                        ("X-Content-Type-Options", "nosniff".to_owned()),
                        ("X-Frame-Options", "DENY".to_owned()),
                        ("Referrer-Policy", "no-referrer".to_owned()),
                        ("Cache-Control", "no-store".to_owned()),
                    ],
                    body: bytes,
                },
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/ide/state") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let root = cfg.workspace_dir.as_deref();
            let srx_tasks_toml =
                root.is_some_and(|r| is_confined_regular_file(r, &[".srx", "tasks.toml"]));
            let vscode_settings =
                root.is_some_and(|r| is_confined_regular_file(r, &[".vscode", "settings.json"]));
            let vscode_keybindings =
                root.is_some_and(|r| is_confined_regular_file(r, &[".vscode", "keybindings.json"]));
            let vscode_tasks =
                root.is_some_and(|r| is_confined_regular_file(r, &[".vscode", "tasks.json"]));
            let cat = srx_kit::I18nCatalog::new();
            let mut locales = cat
                .registered_locales()
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if !locales.iter().any(|l| l == "en") {
                locales.insert(0, "en".to_owned());
            }
            let active_locale = cat.active_locale().as_str().to_owned();
            HttpResponse::json(
                200,
                json!({
                    "trust_default": "Restricted",
                    "settings_schema_count": 5,
                    "keybinding_count": 6,
                    "keybinding_conflict_count": 0,
                    "active_locale": active_locale,
                    "locales": locales,
                    "srx_tasks_toml": srx_tasks_toml,
                    "vscode_settings": vscode_settings,
                    "vscode_keybindings": vscode_keybindings,
                    "vscode_tasks": vscode_tasks,
                }),
            )
        }
        ("POST", "/api/v1/ide/import-vscode") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let session_role = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns).map(|s| s.role.clone()));
            let Some(role) = session_role else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if role == "KioskViewer" {
                record_audit(
                    auth,
                    now_ns,
                    "ide-import-vscode",
                    &role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let Some(root) = cfg.workspace_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No workspace directory configured.".to_owned(),
                ));
            };
            let mut settings_imported = Vec::new();
            let mut settings_skipped = Vec::new();
            let mut blocked_security_keys = Vec::new();
            match read_confined_workspace_utf8(
                root,
                &[".vscode", "settings.json"],
                MAX_IDE_IMPORT_FILE_BYTES,
            ) {
                Ok(Some(raw)) => match srx_kit::import_vscode_settings_jsonc(&raw) {
                    Ok(imp) => {
                        settings_imported = imp.imported_keys;
                        settings_skipped = imp.skipped_keys;
                        blocked_security_keys = imp.blocked_security_keys;
                    }
                    Err(e) => {
                        return HttpResponse::err_json(&WebError::BadRequest(e.to_string()));
                    }
                },
                Ok(None) => {}
                Err(err) => {
                    return HttpResponse::err_json(&err);
                }
            }
            let mut keybindings_imported = 0usize;
            match read_confined_workspace_utf8(
                root,
                &[".vscode", "keybindings.json"],
                MAX_IDE_IMPORT_FILE_BYTES,
            ) {
                Ok(Some(raw)) => match srx_kit::import_vscode_keybindings_jsonc(&raw) {
                    Ok(items) => keybindings_imported = items.len(),
                    Err(e) => {
                        return HttpResponse::err_json(&WebError::BadRequest(e.to_string()));
                    }
                },
                Ok(None) => {}
                Err(err) => {
                    return HttpResponse::err_json(&err);
                }
            }
            record_audit(auth, now_ns, "ide-import-vscode", &role, "dry-run", "OK");
            HttpResponse::json(
                200,
                json!({
                    "applied": false,
                    "auto_run_denied": true,
                    "settings_imported": settings_imported,
                    "settings_skipped": settings_skipped,
                    "blocked_security_keys": blocked_security_keys,
                    "keybindings_imported": keybindings_imported,
                }),
            )
        }
        ("GET", "/api/v1/tasks/summary") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let include_completed = match req.query.get("include_completed") {
                None => false,
                Some(v) if v.eq_ignore_ascii_case("true") || v == "1" => true,
                Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => false,
                Some(_) => {
                    return HttpResponse::err_json(&WebError::BadRequest(
                        "Invalid include_completed query parameter.".to_owned(),
                    ));
                }
            };
            let limit = match req.query.get("limit") {
                None => 64u16,
                Some(s) => match s.parse::<u16>() {
                    Ok(n) if (1..=512).contains(&n) => n,
                    _ => {
                        return HttpResponse::err_json(&WebError::BadRequest(
                            "Invalid limit query parameter (expected 1..=512).".to_owned(),
                        ));
                    }
                },
            };
            let rpc_req = srx_proto::BgTasksSummaryReq {
                include_completed,
                limit,
            };
            let resp = cfg
                .state_dir
                .as_deref()
                .and_then(|sd| get_daemon_tasks_summary(sd, &rpc_req).ok())
                .unwrap_or(srx_proto::BgTasksSummaryResp {
                    active_count: 0,
                    failed_count: 0,
                    entries: Vec::new(),
                    truncated: false,
                });
            record_audit(auth, now_ns, "tasks_summary", &session.role, "api", "OK");
            HttpResponse::json(200, json!(resp))
        }
        ("GET", "/api/v1/workers/health" | "/api/v1/webview/health") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let resp = cfg
                .state_dir
                .as_deref()
                .and_then(|sd| get_daemon_webview_health(sd).ok())
                .unwrap_or(srx_proto::WebviewHealthResp {
                    state: srx_proto::WebviewHealthState::Dormant,
                    pid: None,
                    last_heartbeat_ms: 0,
                    crash_trips: 0,
                    pss_kib: 0,
                    available_in_build: false,
                });
            record_audit(auth, now_ns, "workers_health", &session.role, "api", "OK");
            HttpResponse::json(200, json!(resp))
        }
        ("POST", "/api/v1/workers/restart" | "/api/v1/webview/restart") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "workers_restart",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::WebviewRestartReq, WebError> =
                if req.body.iter().all(u8::is_ascii_whitespace) {
                    Ok(srx_proto::WebviewRestartReq::default())
                } else {
                    serde_json::from_slice(&req.body)
                        .map_err(|e| WebError::BadRequest(format!("Invalid restart JSON: {e}")))
                };
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                restart_daemon_webview(sd, &body)
            }) {
                Ok(resp) => {
                    record_audit(auth, now_ns, "workers_restart", &session.role, "api", "OK");
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "workers_restart",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/media/open") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "media_open",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::MediaStatRangeReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid media open JSON: {e}")));
            let res = parsed.and_then(|body| {
                let rel_ok = !body.rel_path.is_empty()
                    && body.rel_path.len() <= 4096
                    && body.rel_path.trim() == body.rel_path
                    && !body.rel_path.starts_with(['/', '\\'])
                    && !body.rel_path.contains(':')
                    && !body.rel_path.chars().any(is_unsafe_drawer_char)
                    && body.rel_path.split(['/', '\\']).all(|seg| seg != "..");
                let wt_ok = body.worktree_id.len() <= 128
                    && body.worktree_id.trim() == body.worktree_id
                    && body.worktree_id != ".."
                    && !body.worktree_id.contains(['/', '\\'])
                    && !body.worktree_id.chars().any(is_unsafe_drawer_char);
                if !rel_ok || !wt_ok {
                    return Err(WebError::BadRequest("Invalid media rel_path.".to_owned()));
                }
                if let Some(sd) = cfg.state_dir.as_deref()
                    && let Ok(resp) = stat_daemon_media_range(sd, &body)
                {
                    return Ok(resp);
                }
                let root = cfg
                    .workspace_dir
                    .as_deref()
                    .ok_or_else(|| WebError::Forbidden("No workspace directory set.".to_owned()))?;
                let blob = read_workspace_media_blob(root, &body.rel_path, cfg.egress)?;
                Ok(srx_proto::MediaStatRangeResp {
                    rel_path: blob.rel_path,
                    mime_type: blob.content_type.to_owned(),
                    size_bytes: blob.bytes.len() as u64,
                    inline_preview_allowed: true,
                    os_handoff_required: false,
                    token_id: None,
                })
            });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "media_open",
                        &session.role,
                        &resp.rel_path,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "media_open", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/plugins/slot-action") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "plugin_slot_action",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::PluginUiSlotActionReq, WebError> =
                serde_json::from_slice(&req.body).map_err(|e| {
                    WebError::BadRequest(format!("Invalid plugin slot action JSON: {e}"))
                });
            match parsed.and_then(|body| {
                if !is_valid_plugin_id_param(&body.plugin_id) {
                    return Err(WebError::BadRequest("Invalid plugin_id.".to_owned()));
                }
                if !is_valid_drawer_ident(&body.slot_id, 128) {
                    return Err(WebError::BadRequest("Invalid slot_id.".to_owned()));
                }
                if !is_valid_drawer_ident(&body.action_id, 128) {
                    return Err(WebError::BadRequest("Invalid action_id.".to_owned()));
                }
                if let Some(ref payload) = body.payload_json
                    && (payload.len() > MAX_PLUGIN_SLOT_PAYLOAD_BYTES
                        || payload.chars().any(|c| {
                            c == '\0'
                                || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                                || (is_unsafe_drawer_char(c) && !c.is_control())
                        })
                        || serde_json::from_str::<serde_json::Value>(payload).is_err())
                {
                    return Err(WebError::BadRequest("Invalid payload_json.".to_owned()));
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                invoke_daemon_plugin_slot_action(sd, &body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "plugin_slot_action",
                        &session.role,
                        &resp.plugin_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "plugin_slot_action",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/ptc/status") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_status",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let exec_id = match req.query.get("exec_id") {
                Some(raw) if !raw.is_empty() => match raw.parse::<u64>() {
                    Ok(v) if v != 0 => Some(v),
                    _ => {
                        return HttpResponse::err_json(&WebError::BadRequest(
                            "Invalid exec_id query parameter.".to_owned(),
                        ));
                    }
                },
                _ => None,
            };
            let sd = match cfg.state_dir.as_deref() {
                Some(d) => d,
                None => {
                    return HttpResponse::err_json(&WebError::BadRequest(
                        "No --state-dir configured.".to_owned(),
                    ));
                }
            };
            match invoke_daemon_ptc_status(sd, &srx_proto::PtcStatusReq { exec_id }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/ptc/resume") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_resume",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::PtcResumeReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid PTC resume JSON: {e}")));
            match parsed.and_then(|body| {
                body.validate().map_err(WebError::BadRequest)?;
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                invoke_daemon_ptc_resume(sd, &body)
            }) {
                Ok(resp) => {
                    record_audit(auth, now_ns, "ptc_resume", &session.role, "api", "OK");
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "ptc_resume", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/ptc/rollback") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_rollback",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::PtcRollbackReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid PTC rollback JSON: {e}")));
            match parsed.and_then(|body| {
                body.validate().map_err(WebError::BadRequest)?;
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                invoke_daemon_ptc_rollback(sd, &body)
            }) {
                Ok(resp) => {
                    record_audit(auth, now_ns, "ptc_rollback", &session.role, "api", "OK");
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "ptc_rollback", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/ptc/read-span") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "ptc_read_span",
                    &session.role,
                    "tv_kiosk_blocked",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk mode is strictly read-only (INV-SURF-10).".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::PtcReadSpanReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid PTC read-span JSON: {e}")));
            match parsed.and_then(|body| {
                body.validate().map_err(WebError::BadRequest)?;
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                invoke_daemon_ptc_read_span(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/snapshot") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            HttpResponse::json(200, json!(load_daemon(cfg)))
        }
        ("GET", "/api/v1/daemon/blobs") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let validated_name = match req.query.get("name").map(String::as_str) {
                Some(raw) => match validate_blob_filter_name(raw) {
                    Ok(clean) => Some(clean),
                    Err(err) => return HttpResponse::err_json(&err),
                },
                None => None,
            };
            if cfg.egress == EgressTier::AirgapLocal {
                return HttpResponse::json(
                    200,
                    json!(srx_kit::BlobSurfaceView::for_airgap_override()),
                );
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(200, json!(srx_kit::BlobSurfaceView::empty(cfg.egress)));
            };
            match query_daemon_blob_surface(sd, cfg.egress, validated_name.as_deref()) {
                Ok(view) => HttpResponse::json(200, json!(view)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/blobs/stop") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct BlobStopBody {
                id: String,
            }
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_blob_stop",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can stop blob transfers.".to_owned(),
                ));
            }
            if req.body.len() > MAX_BLOB_ACTION_BODY_BYTES {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Blob stop request body exceeds 4 KiB cap.".to_owned(),
                ));
            }
            let parsed: Result<BlobStopBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid blob stop JSON: {e}")));
            let res = parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                stop_daemon_blob_transfer(sd, &body.id)
            });
            match res {
                Ok(val) => {
                    record_audit(auth, now_ns, "daemon_blob_stop", &session.role, "api", "OK");
                    HttpResponse::json(200, val)
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_blob_stop",
                        &session.role,
                        "api",
                        "ERR",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/blobs/explain") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct BlobExplainBody {
                target: String,
            }
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role == "KioskViewer" || session.role == "Kiosk" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_blob_explain",
                    &session.role,
                    "kiosk",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk sessions cannot run blob policy explanations.".to_owned(),
                ));
            }
            if req.body.len() > MAX_BLOB_ACTION_BODY_BYTES {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Blob explain request body exceeds 4 KiB cap.".to_owned(),
                ));
            }
            let parsed: Result<BlobExplainBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid blob explain JSON: {e}")));
            let res = parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                explain_daemon_blob_target(sd, &body.target)
            });
            match res {
                Ok(view) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_blob_explain",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(view))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_blob_explain",
                        &session.role,
                        "api",
                        "ERR",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/mesh") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            if cfg.egress == EgressTier::AirgapLocal {
                return HttpResponse::json(200, json!(MeshBannerState::for_airgap_override()));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(200, json!(MeshBannerState::disabled()));
            };
            match query_daemon_mesh_banner(sd, cfg.egress) {
                Ok(banner) => HttpResponse::json(200, json!(banner)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/proximity") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            if cfg.egress == EgressTier::AirgapLocal {
                return HttpResponse::json(200, json!(ProximitySurfaceView::for_airgap_override()));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(200, json!(ProximitySurfaceView::disabled()));
            };
            match query_daemon_proximity_view(sd, cfg.egress) {
                Ok(view) => HttpResponse::json(200, json!(view)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/proximity/enable") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ProximityEnableBody {
                #[serde(default)]
                ttl_secs: Option<u64>,
            }
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_proximity_enable",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can enable BLE proximity.".to_owned(),
                ));
            }
            if cfg.egress == EgressTier::AirgapLocal {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_proximity_enable",
                    &session.role,
                    "airgap",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "BLE proximity is blocked under AirgapLocal.".to_owned(),
                ));
            }
            if req.body.len() > MAX_PROXIMITY_MUTATE_BODY_BYTES {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_proximity_enable",
                    &session.role,
                    "api",
                    "ERR",
                );
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Proximity enable payload exceeds 4 KiB cap.".to_owned(),
                ));
            }
            let parsed: Result<ProximityEnableBody, WebError> = if req.body.is_empty() {
                Ok(ProximityEnableBody { ttl_secs: None })
            } else {
                serde_json::from_slice(&req.body).map_err(|e| {
                    WebError::BadRequest(format!("Invalid proximity enable JSON: {e}"))
                })
            };
            let res = parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                enable_daemon_proximity(sd, cfg.egress, body.ttl_secs)
            });
            match res {
                Ok(view) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_proximity_enable",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(view))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_proximity_enable",
                        &session.role,
                        "api",
                        "ERR",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/proximity/disable") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ProximityDisableBody {
                #[serde(default)]
                reason: Option<String>,
            }
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_proximity_disable",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can disable BLE proximity.".to_owned(),
                ));
            }
            if req.body.len() > MAX_PROXIMITY_MUTATE_BODY_BYTES {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_proximity_disable",
                    &session.role,
                    "api",
                    "ERR",
                );
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Proximity disable payload exceeds 4 KiB cap.".to_owned(),
                ));
            }
            let parsed: Result<ProximityDisableBody, WebError> = if req.body.is_empty() {
                Ok(ProximityDisableBody { reason: None })
            } else {
                serde_json::from_slice(&req.body).map_err(|e| {
                    WebError::BadRequest(format!("Invalid proximity disable JSON: {e}"))
                })
            };
            let res = parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                disable_daemon_proximity(sd, body.reason.as_deref())
            });
            match res {
                Ok(view) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_proximity_disable",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(view))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_proximity_disable",
                        &session.role,
                        "api",
                        "ERR",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/identity") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(200, json!(srx_kit::IdentityStatusView::inactive()));
            };
            match query_daemon_identity_status(sd, cfg.egress) {
                Ok(view) => HttpResponse::json(200, json!(view)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/identity/devices") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role == "KioskViewer" || session.role == "Kiosk" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_devices",
                    &session.role,
                    "kiosk",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk sessions cannot list identity devices.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(
                    200,
                    json!(srx_proto::IdDeviceListResp {
                        srx_id: None,
                        devices: Vec::new(),
                    }),
                );
            };
            match list_daemon_identity_devices(sd) {
                Ok(list) => HttpResponse::json(200, json!(list)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/identity/federation") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role == "KioskViewer" || session.role == "Kiosk" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_federation",
                    &session.role,
                    "kiosk",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk sessions cannot list identity federation bindings.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(
                    200,
                    json!(srx_proto::IdFederationListResp {
                        bindings: Vec::new(),
                    }),
                );
            };
            match list_daemon_identity_federation(sd) {
                Ok(list) => HttpResponse::json(200, json!(list)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/identity/profiles") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role == "KioskViewer" || session.role == "Kiosk" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_profiles",
                    &session.role,
                    "kiosk",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "TV kiosk sessions cannot list identity profiles.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::json(
                    200,
                    json!(srx_proto::IdProfileListResp {
                        profiles: Vec::new(),
                    }),
                );
            };
            match list_daemon_identity_profiles(sd) {
                Ok(list) => HttpResponse::json(200, json!(list)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/identity/device/add") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_device_add",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can enroll identity devices.".to_owned(),
                ));
            }
            let res = serde_json::from_slice::<srx_proto::IdDeviceAddReq>(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid device add JSON: {e}")))
                .and_then(|mut body| {
                    body.node_id_hex = validate_identity_hex_64(&body.node_id_hex, "node_id_hex")?;
                    body.device_label =
                        validate_identity_label(&body.device_label, "device_label", 64)?;
                    let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                        WebError::BadRequest("No --state-dir configured.".to_owned())
                    })?;
                    add_daemon_identity_device(sd, &body)
                });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_device_add",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_device_add",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/identity/device/revoke") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_device_revoke",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can revoke identity devices.".to_owned(),
                ));
            }
            let res = serde_json::from_slice::<srx_proto::IdDeviceRevokeReq>(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid device revoke JSON: {e}")))
                .and_then(|mut body| {
                    body.node_id_hex = validate_identity_hex_64(&body.node_id_hex, "node_id_hex")?;
                    if let Some(ref reason) = body.reason {
                        body.reason = Some(validate_identity_label(reason, "reason", 256)?);
                    }
                    let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                        WebError::BadRequest("No --state-dir configured.".to_owned())
                    })?;
                    revoke_daemon_identity_device(sd, &body)
                });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_device_revoke",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_device_revoke",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/identity/link-tv") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_link_tv",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can link TV devices.".to_owned(),
                ));
            }
            let res = serde_json::from_slice::<srx_proto::IdLinkTvReq>(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid link-tv JSON: {e}")))
                .and_then(|mut body| {
                    body.pairing_code =
                        validate_identity_label(&body.pairing_code, "pairing_code", 64)?;
                    body.device_label =
                        validate_identity_label(&body.device_label, "device_label", 64)?;
                    if let Some(ref tv_hex) = body.tv_node_id_hex {
                        body.tv_node_id_hex =
                            Some(validate_identity_hex_64(tv_hex, "tv_node_id_hex")?);
                    }
                    let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                        WebError::BadRequest("No --state-dir configured.".to_owned())
                    })?;
                    link_daemon_identity_tv(sd, &body)
                });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_link_tv",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_link_tv",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/identity/federation/bind") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_federation_bind",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can bind identity federation.".to_owned(),
                ));
            }
            if cfg.egress == EgressTier::AirgapLocal {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_federation_bind",
                    &session.role,
                    "airgap",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Federation bind is blocked under AirgapLocal.".to_owned(),
                ));
            }
            let res = serde_json::from_slice::<srx_proto::IdFederationBindReq>(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid federation bind JSON: {e}")))
                .and_then(|body| {
                    let _ = validate_identity_label(&body.expected_issuer, "expected_issuer", 256)?;
                    let _ =
                        validate_identity_label(&body.expected_audience, "expected_audience", 256)?;
                    let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                        WebError::BadRequest("No --state-dir configured.".to_owned())
                    })?;
                    bind_daemon_identity_federation(sd, cfg.egress, &body)
                });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_federation_bind",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_federation_bind",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/identity/federation/revoke") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_identity_federation_revoke",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can revoke federation bindings.".to_owned(),
                ));
            }
            let res = serde_json::from_slice::<srx_proto::IdFederationRevokeReq>(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid federation revoke JSON: {e}")))
                .and_then(|mut body| {
                    body.attestation_id_hex =
                        validate_identity_hex_64(&body.attestation_id_hex, "attestation_id_hex")?;
                    let sd = cfg.state_dir.as_deref().ok_or_else(|| {
                        WebError::BadRequest("No --state-dir configured.".to_owned())
                    })?;
                    revoke_daemon_identity_federation(sd, &body)
                });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_federation_revoke",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_identity_federation_revoke",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/mesh/intent") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mesh_intent",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can mutate compute mesh state.".to_owned(),
                ));
            }
            if cfg.egress == EgressTier::AirgapLocal {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mesh_intent",
                    &session.role,
                    "airgap",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Compute mesh is blocked under AirgapLocal.".to_owned(),
                ));
            }
            let parsed: Result<MeshUiIntent, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid mesh intent JSON: {e}")));
            let res = parsed.and_then(|intent| {
                validate_mesh_intent(&intent)?;
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                dispatch_daemon_mesh_intent(sd, cfg.egress, &intent)
            });
            match res {
                Ok(val) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mesh_intent",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, val)
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mesh_intent",
                        &session.role,
                        "api",
                        "ERR",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/approval") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_approval",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can decide approvals.".to_owned(),
                ));
            }
            let parsed: Result<ApprovalDecideReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid approval JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                decide_daemon_approval(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_approval",
                        &session.role,
                        &format!("{} ({})", rec.id, rec.status),
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_approval",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/run") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "daemon_run", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can update runs.".to_owned(),
                ));
            }
            let parsed: Result<RunUpdateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid run update JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                update_daemon_run(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_run",
                        &session.role,
                        &format!("{} -> {}", rec.id, rec.status),
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "daemon_run", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/worktrees") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worktree_create",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create worktrees.".to_owned(),
                ));
            }
            let parsed: Result<WorktreeCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worktree create JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_worktree(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worktree_create",
                        &session.role,
                        &rec.slug,
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worktree_create",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/worktrees/card") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worktree_card",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can update worktree cards.".to_owned(),
                ));
            }
            let parsed: Result<WorktreeCardUpdateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worktree card JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                update_daemon_worktree_card(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worktree_card",
                        &session.role,
                        &format!("{} -> {}", rec.slug, rec.card_state.as_str()),
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worktree_card",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/worktrees/remove") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worktree_remove",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can remove worktrees.".to_owned(),
                ));
            }
            let parsed: Result<WorktreeRemoveReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worktree remove JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                remove_daemon_worktree(sd, &req_body)
            }) {
                Ok(()) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worktree_remove",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!({ "removed": true }))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worktree_remove",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/runs") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_run_create",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create runs.".to_owned(),
                ));
            }
            let parsed: Result<RunCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid run create JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_run(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_run_create",
                        &session.role,
                        &rec.id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_run_create",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/gates") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(run_id) = req.query.get("run_id").map(String::as_str) else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required query parameter 'run_id'.".to_owned(),
                ));
            };
            match &cfg.state_dir {
                Some(sd) => match list_daemon_gates(sd, run_id) {
                    Ok(gates) => HttpResponse::json(200, json!(gates)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/gates/resolve") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_gate_resolve",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can resolve gates.".to_owned(),
                ));
            }
            let parsed: Result<GateResolveReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid gate resolve JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                resolve_daemon_gate(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_gate_resolve",
                        &session.role,
                        &resp.gate.id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_gate_resolve",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/gates") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_gate_create",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create gates.".to_owned(),
                ));
            }
            let parsed: Result<GateCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid gate create JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_gate(sd, &req_body)
            }) {
                Ok(gate) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_gate_create",
                        &session.role,
                        &gate.id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(gate))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_gate_create",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/tasks") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(run_id) = req.query.get("run_id").map(String::as_str) else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required query parameter 'run_id'.".to_owned(),
                ));
            };
            match &cfg.state_dir {
                Some(sd) => match list_daemon_tasks(sd, run_id) {
                    Ok(tasks) => HttpResponse::json(200, json!(tasks)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/tasks") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_task_create",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create tasks.".to_owned(),
                ));
            }
            let parsed: Result<TaskCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid task create JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_task(sd, &req_body)
            }) {
                Ok(task) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_task_create",
                        &session.role,
                        &task.id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(task))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_task_create",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/tasks/update") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_task_update",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can update tasks.".to_owned(),
                ));
            }
            let parsed: Result<TaskUpdateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid task update JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                update_daemon_task(sd, &req_body)
            }) {
                Ok(task) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_task_update",
                        &session.role,
                        &task.id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(task))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_task_update",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/workers/start") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worker_start",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can start workers.".to_owned(),
                ));
            }
            let parsed: Result<WorkerStartReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worker start JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                start_daemon_worker(sd, &req_body)
            }) {
                Ok(disp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worker_start",
                        &session.role,
                        &disp.dispatch_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(disp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worker_start",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/workers/done") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_worker_done",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can finish workers.".to_owned(),
                ));
            }
            let parsed: Result<WorkerDoneReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worker done JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                finish_daemon_worker(sd, &req_body)
            }) {
                Ok(disp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worker_done",
                        &session.role,
                        &disp.dispatch_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(disp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_worker_done",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/inbox/send") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_inbox_send",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can send inbox messages.".to_owned(),
                ));
            }
            let parsed: Result<MailboxSendReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid inbox send JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                send_daemon_mailbox(sd, &req_body)
            }) {
                Ok(msg) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_inbox_send",
                        &session.role,
                        &msg.id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(msg))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_inbox_send",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/inbox/check") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let parsed: Result<MailboxCheckReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid inbox check JSON: {e}")));
            let req_body = match parsed {
                Ok(body) => body,
                Err(err) => return HttpResponse::err_json(&err),
            };
            if req_body.mark_read && session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_inbox_check",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can mark inbox messages as read.".to_owned(),
                ));
            }
            match cfg.state_dir.as_deref() {
                Some(sd) => match check_daemon_mailbox(sd, &req_body) {
                    Ok(msgs) => {
                        if req_body.mark_read {
                            record_audit(
                                auth,
                                now_ns,
                                "daemon_inbox_check",
                                &session.role,
                                &req_body.recipient,
                                "OK",
                            );
                        }
                        HttpResponse::json(200, json!(msgs))
                    }
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/pairs") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match list_daemon_pairs(sd) {
                    Ok(pairs) => HttpResponse::json(200, json!(pairs)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/pairs") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_pair_create",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can pair devices.".to_owned(),
                ));
            }
            let parsed: Result<PairCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid pair create JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_pair(sd, &req_body)
            }) {
                Ok(pair) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_pair_create",
                        &session.role,
                        &pair.surface,
                        "OK",
                    );
                    HttpResponse::json(200, json!(pair))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_pair_create",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/workspace/daemon/pair/approve") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can approve devices.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let device_id = form.get("device_id").cloned().unwrap_or_default();
            let approve = form.get("approve").map(String::as_str) != Some("false");
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match approve_daemon_pair(
                    sd,
                    &PairApproveReq {
                        device_id,
                        approve,
                        actor: format!("web:{}", session.sas_code),
                    },
                ) {
                    Ok(rec) => (
                        "alert-ok",
                        format!(
                            "Device {} approved={} revoked={}.",
                            rec.id, rec.approved, rec.revoked
                        ),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/create") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can create threads.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let title = form.get("title").cloned().unwrap_or_default();
            let provider = form
                .get("provider")
                .cloned()
                .unwrap_or_else(|| "claude".to_owned());
            let model = form
                .get("model")
                .cloned()
                .unwrap_or_else(|| "default".to_owned());
            let env_mode = form
                .get("env_mode")
                .and_then(|raw| ThreadEnvMode::parse_slug(raw))
                .unwrap_or(ThreadEnvMode::Worktree);
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match create_daemon_thread(
                    sd,
                    &ThreadCreateReq {
                        title,
                        provider,
                        model,
                        env_mode,
                        worktree_id: None,
                        branch: None,
                    },
                ) {
                    Ok(t) => (
                        "alert-ok",
                        format!("Created thread {} [{}/{}].", t.id, t.provider, t.model),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/model") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can switch models.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let thread_id = form.get("thread_id").cloned().unwrap_or_default();
            let provider = form
                .get("provider")
                .cloned()
                .unwrap_or_else(|| "claude".to_owned());
            let model = form
                .get("model")
                .cloned()
                .unwrap_or_else(|| "default".to_owned());
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match switch_daemon_thread_model(
                    sd,
                    &ThreadSwitchModelReq {
                        thread_id,
                        provider,
                        model,
                        reason: Some("web ui swap".to_owned()),
                    },
                ) {
                    Ok(t) => (
                        "alert-ok",
                        format!("Thread {} switched to {}/{}.", t.id, t.provider, t.model),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/queue") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can queue thread prompts.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let thread_id = form.get("thread_id").cloned().unwrap_or_default();
            let mode = match form.get("mode").map(String::as_str) {
                Some("queue") => srx_proto::ThreadQueueMode::Queue,
                _ => srx_proto::ThreadQueueMode::Steer,
            };
            let prompt = form.get("prompt").cloned().unwrap_or_default();
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match push_daemon_thread_queue(
                    sd,
                    &ThreadQueuePushReq {
                        thread_id,
                        mode,
                        prompt,
                    },
                ) {
                    Ok(item) => (
                        "alert-ok",
                        format!(
                            "Queued {} prompt {} on {}.",
                            item.mode.as_str(),
                            item.id,
                            item.thread_id
                        ),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/handoff") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can hand off threads.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let thread_id = form.get("thread_id").cloned().unwrap_or_default();
            let target_provider = form
                .get("target_provider")
                .cloned()
                .unwrap_or_else(|| "codex".to_owned());
            let target_model = form
                .get("target_model")
                .cloned()
                .unwrap_or_else(|| "default".to_owned());
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match handoff_daemon_thread(
                    sd,
                    &ThreadHandoffReq {
                        source_thread_id: thread_id,
                        target_provider,
                        target_model,
                        summary: None,
                        create_worktree: false,
                    },
                ) {
                    Ok(resp) => (
                        "alert-ok",
                        format!(
                            "Handed off {} -> {} [{}/{}].",
                            resp.source_thread_id,
                            resp.target_thread.id,
                            resp.target_thread.provider,
                            resp.target_thread.model
                        ),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/checkpoint") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can create checkpoints.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let thread_id = form.get("thread_id").cloned().unwrap_or_default();
            let label = form
                .get("label")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let turn_index = form
                .get("turn_index")
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(1);
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match create_daemon_thread_checkpoint(
                    sd,
                    &ThreadCheckpointCreateReq {
                        thread_id,
                        turn_index,
                        label,
                    },
                ) {
                    Ok(cp) => (
                        "alert-ok",
                        format!("Saved checkpoint {} on {}.", cp.id, cp.thread_id),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/revert") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can revert checkpoints.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let thread_id = form.get("thread_id").cloned().unwrap_or_default();
            let checkpoint_id = form.get("checkpoint_id").cloned().unwrap_or_default();
            let expected_tree_oid = form
                .get("expected_tree_oid")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let revert_files = form
                .get("revert_files")
                .is_some_and(|v| v == "1" || v == "true" || v == "on");
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match revert_daemon_thread_checkpoint(
                    sd,
                    &ThreadCheckpointRevertReq {
                        thread_id,
                        checkpoint_id,
                        revert_files,
                        expected_tree_oid,
                    },
                ) {
                    Ok(resp) => (
                        "alert-ok",
                        format!(
                            "Reverted {} to checkpoint {} (tree {}).",
                            resp.thread_id, resp.checkpoint_id, resp.restored_tree_oid
                        ),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/thread/archive") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can archive threads.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let thread_id = form.get("thread_id").cloned().unwrap_or_default();
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match archive_daemon_thread(sd, &ThreadArchiveReq { thread_id }) {
                    Ok(t) => ("alert-ok", format!("Archived thread {}.", t.id)),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree/commit") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can commit worktrees.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let worktree_id = form.get("worktree_id").cloned().unwrap_or_default();
            let message = form.get("message").cloned().unwrap_or_default();
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match commit_daemon_worktree(
                    sd,
                    &WorktreeCommitReq {
                        worktree_id,
                        message,
                        stage_all: true,
                    },
                ) {
                    Ok(resp) => (
                        "alert-ok",
                        format!(
                            "Committed {} on {} ({}).",
                            resp.commit_oid, resp.branch, resp.summary
                        ),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree/push") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can push worktree branches.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let notice = if cfg.egress == EgressTier::AirgapLocal {
                (
                    "alert-bad",
                    "Worktree push blocked in AirgapLocal mode.".to_owned(),
                )
            } else {
                let worktree_id = form.get("worktree_id").cloned().unwrap_or_default();
                let remote = form
                    .get("remote")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                match cfg.state_dir.as_deref() {
                    Some(sd) => match push_daemon_worktree(
                        sd,
                        &WorktreePushReq {
                            worktree_id,
                            remote,
                            set_upstream: false,
                            approval_actor: Some("web-operator".to_owned()),
                        },
                    ) {
                        Ok(resp) => (
                            "alert-ok",
                            format!(
                                "Pushed {} to {} ({}).",
                                resp.branch, resp.remote, resp.message
                            ),
                        ),
                        Err(e) => ("alert-bad", e.to_string()),
                    },
                    None => ("alert-warn", "No --state-dir configured.".to_owned()),
                }
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/worktree/pr-draft") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can draft pull requests.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let worktree_id = form.get("worktree_id").cloned().unwrap_or_default();
            let base_branch = form
                .get("base_branch")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let notice = match cfg.state_dir.as_deref() {
                Some(sd) => match draft_daemon_worktree_pr(
                    sd,
                    &WorktreePrDraftReq {
                        worktree_id,
                        base_branch,
                        title: None,
                    },
                ) {
                    Ok(draft) => (
                        "alert-ok",
                        format!(
                            "Drafted PR: {} ({} -> {}).",
                            draft.title, draft.head_branch, draft.base_branch
                        ),
                    ),
                    Err(e) => ("alert-bad", e.to_string()),
                },
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/api/v1/daemon/pairs/revoke") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_pair_revoke",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can revoke devices.".to_owned(),
                ));
            }
            let parsed: Result<PairRevokeReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid pair revoke JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                revoke_daemon_pair(sd, &req_body)
            }) {
                Ok(()) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_pair_revoke",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!({ "revoked": true }))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_pair_revoke",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/pairs/approve") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can approve devices.".to_owned(),
                ));
            }
            let parsed: Result<PairApproveReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid pair approve JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                approve_daemon_pair(sd, &body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_pair_approve",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/worktrees/commit") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can commit worktrees.".to_owned(),
                ));
            }
            let parsed: Result<WorktreeCommitReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worktree commit JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                commit_daemon_worktree(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/worktrees/push") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can push branches.".to_owned(),
                ));
            }
            let parsed: Result<WorktreePushReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worktree push JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                push_daemon_worktree(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/worktrees/pr-draft") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let parsed: Result<WorktreePrDraftReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid PR draft JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                draft_daemon_worktree_pr(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/delta") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match fetch_daemon_delta_snapshot(sd) {
                    Ok(snap) => HttpResponse::json(200, json!(snap)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/collab/cursors") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let room_id = match req.query.get("room_id") {
                None => String::new(),
                Some(raw) => {
                    let t = raw.trim();
                    if t.is_empty() {
                        String::new()
                    } else if t.len() > 128
                        || t == "."
                        || t == ".."
                        || t.contains("..")
                        || !t
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    {
                        return HttpResponse::err_json(&WebError::BadRequest(
                            "Invalid room_id query parameter.".to_owned(),
                        ));
                    } else {
                        t.to_owned()
                    }
                }
            };
            match &cfg.state_dir {
                Some(sd) => match fetch_daemon_collab_cursors(
                    sd,
                    &srx_proto::CollabPeerCursorsReq {
                        room_id,
                        doc_id: None,
                    },
                ) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/delta/record") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can record Delta ops.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaRecordOpReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta record JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                record_daemon_delta_op(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/delta/fork") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can fork Delta worktrees.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaForkReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta fork JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                fork_daemon_delta_worktree(sd, &body)
            }) {
                Ok(wt) => HttpResponse::json(200, json!(wt)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/delta/comment") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can mutate Delta comments.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaCommentReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta comment JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                comment_daemon_delta(sd, &body)
            }) {
                Ok(c) => HttpResponse::json(200, json!(c)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/delta/rewind") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can rewind Delta worktrees.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaRewindReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta rewind JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                rewind_daemon_delta(sd, &body)
            }) {
                Ok(wt) => HttpResponse::json(200, json!(wt)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/delta/switch") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can switch Delta worktrees.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaSwitchReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta switch JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                switch_daemon_delta_worktree(sd, &body)
            }) {
                Ok(wt) => HttpResponse::json(200, json!(wt)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/delta/blame") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaBlameReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta blame JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                blame_daemon_delta(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/delta/share") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can share Delta threads.".to_owned(),
                ));
            }
            let parsed: Result<srx_proto::DeltaShareReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid delta share JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                share_daemon_delta(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/threads") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match list_daemon_threads(sd) {
                    Ok(items) => HttpResponse::json(200, json!(items)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/threads") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create threads.".to_owned(),
                ));
            }
            let parsed: Result<ThreadCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid thread JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_thread(sd, &body)
            }) {
                Ok(rec) => HttpResponse::json(200, json!(rec)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/threads/model") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can switch models.".to_owned(),
                ));
            }
            let parsed: Result<ThreadSwitchModelReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid switch-model JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                switch_daemon_thread_model(sd, &body)
            }) {
                Ok(rec) => HttpResponse::json(200, json!(rec)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/threads/queue") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can queue thread prompts.".to_owned(),
                ));
            }
            let parsed: Result<ThreadQueuePushReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid thread queue JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                push_daemon_thread_queue(sd, &body)
            }) {
                Ok(item) => HttpResponse::json(200, json!(item)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/threads/queue") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let thread_id = req.query.get("thread_id").cloned().unwrap_or_default();
            match &cfg.state_dir {
                Some(sd) => match list_daemon_thread_queue(sd, &ThreadQueueListReq { thread_id }) {
                    Ok(items) => HttpResponse::json(200, json!(items)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/threads/handoff") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can hand off threads.".to_owned(),
                ));
            }
            let parsed: Result<ThreadHandoffReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid handoff JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                handoff_daemon_thread(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/threads/checkpoints") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create checkpoints.".to_owned(),
                ));
            }
            let parsed: Result<ThreadCheckpointCreateReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid checkpoint JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_thread_checkpoint(sd, &body)
            }) {
                Ok(rec) => HttpResponse::json(200, json!(rec)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/threads/checkpoints") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let thread_id = req.query.get("thread_id").cloned().unwrap_or_default();
            match &cfg.state_dir {
                Some(sd) => {
                    match list_daemon_thread_checkpoints(sd, &ThreadCheckpointListReq { thread_id })
                    {
                        Ok(items) => HttpResponse::json(200, json!(items)),
                        Err(err) => HttpResponse::err_json(&err),
                    }
                }
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/threads/checkpoints/revert") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can revert checkpoints.".to_owned(),
                ));
            }
            let parsed: Result<ThreadCheckpointRevertReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid revert JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                revert_daemon_thread_checkpoint(sd, &body)
            }) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/threads/archive") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can archive threads.".to_owned(),
                ));
            }
            let parsed: Result<ThreadArchiveReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid archive JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                archive_daemon_thread(sd, &body)
            }) {
                Ok(rec) => HttpResponse::json(200, json!(rec)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/verify/self-test") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_verify_self_test",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can run verify self-test.".to_owned(),
                ));
            }
            let res = cfg
                .state_dir
                .as_deref()
                .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))
                .and_then(run_daemon_verify_self_test);
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_verify_self_test",
                        &session.role,
                        if resp.ok { "pass" } else { "fail" },
                        if resp.ok { "OK" } else { "DENY" },
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_verify_self_test",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/plugins") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match list_daemon_plugins(sd) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/plugins/explain") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(plugin_id) = req.query.get("id").map(|s| s.as_str()) else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required plugin id query parameter.".to_owned(),
                ));
            };
            if plugin_id.is_empty()
                || plugin_id.len() > 128
                || !plugin_id.contains('/')
                || plugin_id.contains("..")
                || plugin_id
                    .chars()
                    .any(|c| c.is_control() || is_bidi_override(c))
            {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Invalid plugin id query parameter.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match explain_daemon_plugin(sd, plugin_id) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/plugins/slots") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match list_daemon_plugin_slots(sd) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/plugins/panel") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match list_daemon_plugins(sd) {
                    Ok(resp) => {
                        let slots = list_daemon_plugin_slots(sd)
                            .map(|s| s.slots)
                            .unwrap_or_default();
                        HttpResponse::html(
                            200,
                            render_plugin_catalog_html(resp.safe_mode, &resp.plugins, &slots),
                        )
                    }
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/plugins/iframe") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(plugin_id) = req.query.get("id").map(|s| s.as_str()) else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required plugin id query parameter.".to_owned(),
                ));
            };
            let Some(widget_uri) = req.query.get("uri").map(|s| s.as_str()) else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required widget uri query parameter.".to_owned(),
                ));
            };
            if plugin_id.is_empty()
                || plugin_id.len() > 128
                || !plugin_id.contains('/')
                || plugin_id.contains("..")
                || plugin_id
                    .chars()
                    .any(|c| c.is_control() || is_bidi_override(c))
            {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Invalid plugin id query parameter.".to_owned(),
                ));
            }
            let title = req
                .query
                .get("title")
                .map(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(plugin_id);
            match &cfg.state_dir {
                Some(sd) => match list_daemon_plugins(sd) {
                    Ok(resp) => {
                        if resp.safe_mode {
                            return HttpResponse::err_json(&WebError::Forbidden(
                                "Plugin ui:// iframes are disabled in safe mode.".to_owned(),
                            ));
                        }
                        let Some(plugin) = resp.plugins.iter().find(|p| p.plugin_id == plugin_id)
                        else {
                            return HttpResponse::err_json(&WebError::Forbidden(
                                "Plugin is not installed.".to_owned(),
                            ));
                        };
                        let is_active =
                            matches!(plugin.state, srx_proto::PluginLifecycleState::Active);
                        let is_revoked =
                            matches!(plugin.state, srx_proto::PluginLifecycleState::Revoked);
                        let manifest = srx_proto::McpAppManifest {
                            mcp_server_id: plugin.plugin_id.clone(),
                            widget_uri: widget_uri.to_owned(),
                            title: title.to_owned(),
                            max_payload_bytes: srx_kit::MAX_WIDGET_FRAME_BYTES as u32,
                            requires_iframe: true,
                            fallback_schema_ver: 1,
                        };
                        match render_sandboxed_plugin_iframe_html(&manifest, is_active, is_revoked)
                        {
                            Ok(html) => HttpResponse::html(200, html),
                            Err(err) => HttpResponse::err_json(&err),
                        }
                    }
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/plugins/enable") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_plugin_enable",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can enable plugins.".to_owned(),
                ));
            }
            let parsed: Result<PluginToggleApiReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid plugin enable JSON: {e}")));
            match parsed.and_then(|body| {
                if !is_valid_plugin_id_param(&body.plugin_id) {
                    return Err(WebError::BadRequest("Invalid plugin_id.".to_owned()));
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                enable_daemon_plugin(sd, &body.plugin_id)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_enable",
                        &session.role,
                        &resp.plugin_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_enable",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/plugins/disable") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_plugin_disable",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can disable plugins.".to_owned(),
                ));
            }
            let parsed: Result<PluginToggleApiReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid plugin disable JSON: {e}")));
            match parsed.and_then(|body| {
                if !is_valid_plugin_id_param(&body.plugin_id) {
                    return Err(WebError::BadRequest("Invalid plugin_id.".to_owned()));
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                disable_daemon_plugin(sd, &body.plugin_id)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_disable",
                        &session.role,
                        &resp.plugin_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_disable",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/plugins/revoke") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_plugin_revoke",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can revoke plugins.".to_owned(),
                ));
            }
            let parsed: Result<PluginRevokeApiReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid plugin revoke JSON: {e}")));
            match parsed.and_then(|body| {
                if !is_valid_plugin_id_param(&body.plugin_id) {
                    return Err(WebError::BadRequest("Invalid plugin_id.".to_owned()));
                }
                let reason = body.reason.trim();
                if reason.is_empty()
                    || reason.len() > 256
                    || reason
                        .chars()
                        .any(|c| c.is_control() || is_bidi_override(c))
                {
                    return Err(WebError::BadRequest("Invalid revoke reason.".to_owned()));
                }
                if body.epoch == 0 {
                    return Err(WebError::BadRequest(
                        "Revoke epoch must be >= 1.".to_owned(),
                    ));
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                revoke_daemon_plugin(sd, &body.plugin_id, reason, body.epoch)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_revoke",
                        &session.role,
                        &resp.plugin_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_revoke",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/plugins/approve") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_plugin_approve",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can approve plugins.".to_owned(),
                ));
            }
            let parsed: Result<PluginApproveApiReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid plugin approve JSON: {e}")));
            match parsed.and_then(|body| {
                if !is_valid_plugin_id_param(&body.plugin_id) {
                    return Err(WebError::BadRequest("Invalid plugin_id.".to_owned()));
                }
                if !is_lower_hex_64(&body.repo_root_hash_hex) {
                    return Err(WebError::BadRequest(
                        "Invalid repo_root_hash_hex; expected 64 lowercase hex chars.".to_owned(),
                    ));
                }
                if !body
                    .bundle_cas_digest
                    .strip_prefix("blake3:")
                    .is_some_and(is_lower_hex_64)
                {
                    return Err(WebError::BadRequest(
                        "Invalid bundle_cas_digest; expected blake3:<64hex>.".to_owned(),
                    ));
                }
                if !body
                    .capability_set_sha256
                    .strip_prefix("sha256:")
                    .is_some_and(is_lower_hex_64)
                {
                    return Err(WebError::BadRequest(
                        "Invalid capability_set_sha256; expected sha256:<64hex>.".to_owned(),
                    ));
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                let req = srx_proto::PluginApproveReq {
                    repo_root_hash_hex: body.repo_root_hash_hex,
                    plugin_id: body.plugin_id,
                    bundle_cas_digest: body.bundle_cas_digest,
                    capability_set_sha256: body.capability_set_sha256,
                    signer_key_pin: body.signer_key_pin,
                    approval_surface: srx_proto::SurfaceKind::Web,
                    approved_by: "web-operator".to_owned(),
                    principal_kind: "User".to_owned(),
                };
                approve_daemon_plugin(sd, &req)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_approve",
                        &session.role,
                        &resp.plugin_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_approve",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/plugins/remove") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_plugin_remove",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can remove plugins.".to_owned(),
                ));
            }
            let parsed: Result<PluginToggleApiReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid plugin remove JSON: {e}")));
            match parsed.and_then(|body| {
                if !is_valid_plugin_id_param(&body.plugin_id) {
                    return Err(WebError::BadRequest("Invalid plugin_id.".to_owned()));
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                remove_daemon_plugin(sd, &body.plugin_id)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_remove",
                        &session.role,
                        &resp.plugin_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plugin_remove",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/mcp/status") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match query_daemon_mcp_status(sd) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/mcp/probe") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_probe",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can run MCP probes.".to_owned(),
                ));
            }
            let parsed: Result<McpProbeReq, WebError> = if req.body.is_empty() {
                Ok(McpProbeReq::default())
            } else {
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid MCP probe JSON: {e}")))
            };
            let res = parsed.and_then(|probe_req| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                run_daemon_mcp_probe(sd, &probe_req)
            });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_probe",
                        &session.role,
                        if resp.ok { "pass" } else { "fail" },
                        if resp.ok { "OK" } else { "DENY" },
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_probe",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/mcp/grants") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let session_id = req.query.get("session_id").cloned();
            let server_id = req.query.get("server_id").cloned();
            let filter = McpGrantsListReq {
                session_id,
                server_id,
            };
            match &cfg.state_dir {
                Some(sd) => match query_daemon_mcp_grants(sd, &filter) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/mcp/grant") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_grant",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can grant MCP tools.".to_owned(),
                ));
            }
            let parsed: Result<McpGrantReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid MCP grant JSON: {e}")));
            let res = parsed.and_then(|grant_req| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                grant_daemon_mcp_tool(sd, &grant_req)
            });
            match res {
                Ok(resp) => {
                    record_audit(auth, now_ns, "daemon_mcp_grant", &session.role, "api", "OK");
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_grant",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/mcp/revoke") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_revoke",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can revoke MCP grants.".to_owned(),
                ));
            }
            let parsed: Result<McpRevokeReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid MCP revoke JSON: {e}")));
            let res = parsed.and_then(|revoke_req| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                revoke_daemon_mcp_tool(sd, &revoke_req)
            });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_revoke",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_revoke",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/mcp/call") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_mcp_call",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can call MCP tools.".to_owned(),
                ));
            }
            let parsed: Result<McpCallReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid MCP call JSON: {e}")));
            let res = parsed.and_then(|call_req| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                call_daemon_mcp_tool(sd, &call_req)
            });
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_call",
                        &session.role,
                        if resp.ok { "pass" } else { "fail" },
                        if resp.ok { "OK" } else { "DENY" },
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_mcp_call",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/relay/probe") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_relay_probe",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can run relay probes.".to_owned(),
                ));
            }
            let res = cfg
                .state_dir
                .as_deref()
                .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))
                .and_then(run_daemon_relay_probe);
            match res {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_relay_probe",
                        &session.role,
                        if resp.ok { "pass" } else { "fail" },
                        if resp.ok { "OK" } else { "DENY" },
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_relay_probe",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/swarm/events") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let max_events = match req.query.get("max_events") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(n) if (1..=(MAX_SWARM_EVENTS as u32)).contains(&n) => n,
                    _ => {
                        return HttpResponse::err_json(&WebError::BadRequest(format!(
                            "Invalid max_events: must be 1..={MAX_SWARM_EVENTS}."
                        )));
                    }
                },
                None => 32,
            };
            let run_id = match req.query.get("run_id") {
                Some(raw) => {
                    if raw.len() != 32 {
                        return HttpResponse::err_json(&WebError::BadRequest(
                            "Invalid run_id: expected 32 hex characters.".to_owned(),
                        ));
                    }
                    let mut id = [0u8; 16];
                    let bytes = raw.as_bytes();
                    for i in 0..16 {
                        let (Some(hi), Some(lo)) =
                            (hex_val(bytes[i * 2]), hex_val(bytes[i * 2 + 1]))
                        else {
                            return HttpResponse::err_json(&WebError::BadRequest(
                                "Invalid run_id: expected 32 hex characters.".to_owned(),
                            ));
                        };
                        id[i] = (hi << 4) | lo;
                    }
                    Some(id)
                }
                None => None,
            };
            let sub_req = SwarmEventSubscribeRequest { run_id, max_events };
            let res = cfg
                .state_dir
                .as_deref()
                .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))
                .and_then(|sd| query_daemon_swarm_events(sd, &sub_req, Duration::from_millis(120)));
            match res {
                Ok(events) => {
                    let count = events.len();
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_swarm_events",
                        &session.role,
                        "api",
                        "OK",
                    );
                    HttpResponse::json(200, json!({ "events": events, "count": count }))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_swarm_events",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/swarm/work") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_swarm_work",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can dispatch /work waves.".to_owned(),
                ));
            }
            let parsed: Result<WorkDispatchRequest, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid work dispatch JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                dispatch_daemon_work(sd, &body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_swarm_work",
                        &session.role,
                        if resp.valid { "pass" } else { "fail" },
                        if resp.valid { "OK" } else { "DENY" },
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_swarm_work",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/swarm/loop") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "daemon_swarm_loop",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can start /loop runs.".to_owned(),
                ));
            }
            let parsed: Result<LoopStartRequest, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid loop start JSON: {e}")));
            match parsed.and_then(|body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                start_daemon_loop(sd, &body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_swarm_loop",
                        &session.role,
                        if resp.accepted { "pass" } else { "fail" },
                        if resp.accepted { "OK" } else { "DENY" },
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_swarm_loop",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/plan/item") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(key) = req.query.get("key").filter(|k| !k.is_empty()) else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "Missing required query parameter: key.".to_owned(),
                ));
            };
            match &cfg.state_dir {
                Some(sd) => match get_daemon_plan_item(sd, key) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("GET", "/api/v1/daemon/plan/items") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.state_dir {
                Some(sd) => match list_daemon_plan_items(sd) {
                    Ok(resp) => HttpResponse::json(200, json!(resp)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                )),
            }
        }
        ("POST", "/api/v1/daemon/plan/mutate") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "daemon_plan", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can mutate plan tasks.".to_owned(),
                ));
            }
            let parsed: Result<PlanMutationOp, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid plan mutate JSON: {e}")));
            match parsed.and_then(|op| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                mutate_daemon_plan(sd, &op)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_plan",
                        &session.role,
                        &resp.item.key,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "daemon_plan", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/worktree-diff") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let parsed: Result<WorktreeDiffReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid worktree diff JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                fetch_daemon_worktree_diff(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "daemon_wt_diff",
                        &session.role,
                        &resp.worktree_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "daemon_wt_diff", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/session/spawn") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "pty_spawn", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can spawn PTY sessions.".to_owned(),
                ));
            }
            let parsed: Result<SessionSpawnReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid session spawn JSON: {e}")));
            match parsed.and_then(|req_body| {
                if let Some(ws) = cfg.workspace_dir.as_deref()
                    && let Some(raw_cwd) = req_body.cwd.as_deref()
                {
                    let canon_ws = fs::canonicalize(ws).map_err(|_| {
                        WebError::Forbidden("PTY cwd must reside inside workspace_dir.".to_owned())
                    })?;
                    let canon_cwd = fs::canonicalize(raw_cwd).map_err(|_| {
                        WebError::Forbidden("PTY cwd must reside inside workspace_dir.".to_owned())
                    })?;
                    if !canon_cwd.starts_with(&canon_ws) {
                        return Err(WebError::Forbidden(
                            "PTY cwd must reside inside workspace_dir.".to_owned(),
                        ));
                    }
                }
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                spawn_daemon_session(sd, &req_body)
            }) {
                Ok(info) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pty_spawn",
                        &session.role,
                        &info.session_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(info))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "pty_spawn", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/session/read") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let parsed: Result<SessionReadReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid session read JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                let mut resp = read_daemon_session(sd, &req_body)?;
                resp.data_utf8 = sanitize_terminal_output(&resp.data_utf8);
                Ok(resp)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pty_read",
                        &session.role,
                        &resp.session_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "pty_read", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/session/write") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "pty_write", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can write to PTYs.".to_owned(),
                ));
            }
            let parsed: Result<SessionWriteReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid session write JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                let sid = req_body.session_id.clone();
                write_daemon_session(sd, &req_body)?;
                Ok(sid)
            }) {
                Ok(sid) => {
                    record_audit(auth, now_ns, "pty_write", &session.role, &sid, "OK");
                    HttpResponse::json(200, json!({ "written": true, "session_id": sid }))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "pty_write", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/session/kill") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "pty_kill", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can kill PTY sessions.".to_owned(),
                ));
            }
            let parsed: Result<SessionKillReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid session kill JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                let sid = req_body.session_id.clone();
                kill_daemon_session(sd, &req_body)?;
                Ok(sid)
            }) {
                Ok(sid) => {
                    record_audit(auth, now_ns, "pty_kill", &session.role, &sid, "OK");
                    HttpResponse::json(200, json!({ "killed": true, "session_id": sid }))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "pty_kill", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/usage") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match fetch_daemon_usage(sd) {
                Ok(usage) => HttpResponse::json(200, json!(usage)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/quota") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match fetch_daemon_quota_summary(sd) {
                Ok(quota) => HttpResponse::json(200, json!(quota)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/pool") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match fetch_daemon_pool_status(sd) {
                Ok(pool) => HttpResponse::json(200, json!(pool)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/schedules") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match list_daemon_schedules(sd) {
                Ok(rows) => HttpResponse::json(200, json!(rows)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/schedules") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "schedule_create",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can create schedules.".to_owned(),
                ));
            }
            let parsed: Result<ScheduleCreateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid schedule create JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                create_daemon_schedule(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_create",
                        &session.role,
                        &rec.automation_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_create",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/schedules/delete") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "schedule_delete",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can delete schedules.".to_owned(),
                ));
            }
            let parsed: Result<ScheduleIdReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid schedule delete JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                let id = req_body.automation_id.clone();
                let deleted = delete_daemon_schedule(sd, &req_body)?;
                Ok((id, deleted))
            }) {
                Ok((id, deleted)) => {
                    record_audit(auth, now_ns, "schedule_delete", &session.role, &id, "OK");
                    HttpResponse::json(200, json!({ "deleted": deleted, "automation_id": id }))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_delete",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/schedules/toggle") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "schedule_toggle",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can toggle schedules.".to_owned(),
                ));
            }
            let parsed: Result<ScheduleToggleReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid schedule toggle JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                toggle_daemon_schedule(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_toggle",
                        &session.role,
                        &rec.automation_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_toggle",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/schedules/run-now") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "schedule_run_now",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can run schedules.".to_owned(),
                ));
            }
            let parsed: Result<ScheduleIdReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid schedule run JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                run_daemon_schedule_now(sd, &req_body)
            }) {
                Ok(rec) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_run_now",
                        &session.role,
                        &rec.automation_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(rec))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "schedule_run_now",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/daemon/customizations") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match list_daemon_customizations(sd) {
                Ok(resp) => HttpResponse::json(200, json!(resp)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/chat/sessions") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let include_archived = matches!(
                req.query.get("include_archived").map(String::as_str),
                Some("1" | "true")
            );
            match list_daemon_chat_sessions_with_archived(sd, include_archived) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "chat_sessions_list",
                        &session.role,
                        "/api/v1/daemon/chat/sessions",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/chat/sessions/update") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "chat_session_update",
                    &session.role,
                    "/api/v1/daemon/chat/sessions/update",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: ChatSessionUpdateReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid chat session update JSON: {e}"
                    )));
                }
            };
            match update_daemon_chat_session(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "chat_session_update",
                        &session.role,
                        "/api/v1/daemon/chat/sessions/update",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/chat/sessions") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "chat_session_create",
                    &session.role,
                    "/api/v1/daemon/chat/sessions",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: ChatSessionCreateReq = if req.body.is_empty() {
                ChatSessionCreateReq::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return HttpResponse::err_json(&WebError::BadRequest(format!(
                            "Invalid chat session JSON: {e}"
                        )));
                    }
                }
            };
            match create_daemon_chat_session(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "chat_session_create",
                        &session.role,
                        "/api/v1/daemon/chat/sessions",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/chat/sessions/get") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: ChatSessionIdReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid chat session get JSON: {e}"
                    )));
                }
            };
            match get_daemon_chat_session(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "chat_session_get",
                        &session.role,
                        "/api/v1/daemon/chat/sessions/get",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/chat/prompt") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let payload: ChatPromptReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid chat prompt JSON: {e}"
                    )));
                }
            };
            if !payload.btw && session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "chat_prompt",
                    &session.role,
                    "/api/v1/daemon/chat/prompt",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required for mutating chat prompts.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match send_daemon_chat_prompt(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        if payload.btw {
                            "chat_btw"
                        } else {
                            "chat_prompt"
                        },
                        &session.role,
                        "/api/v1/daemon/chat/prompt",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/chat/revert") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "chat_revert",
                    &session.role,
                    "/api/v1/daemon/chat/revert",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: ChatRevertReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid chat revert JSON: {e}"
                    )));
                }
            };
            match revert_daemon_chat(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "chat_revert",
                        &session.role,
                        "/api/v1/daemon/chat/revert",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/chat/compact") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "chat_compact",
                    &session.role,
                    "/api/v1/daemon/chat/compact",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: ChatCompactReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid chat compact JSON: {e}"
                    )));
                }
            };
            match compact_daemon_chat(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "chat_compact",
                        &session.role,
                        "/api/v1/daemon/chat/compact",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/pins") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match sync_daemon_pins(sd, &PinSyncReq::default()) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pins_get",
                        &session.role,
                        "/api/v1/daemon/pins",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/pins") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "pins_sync",
                    &session.role,
                    "/api/v1/daemon/pins",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: PinSyncReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid pins JSON: {e}"
                    )));
                }
            };
            match sync_daemon_pins(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "pins_sync",
                        &session.role,
                        "/api/v1/daemon/pins",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/diffs/comments") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match list_daemon_diff_comments(sd, &DiffCommentListReq::default()) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "diff_comments_list",
                        &session.role,
                        "/api/v1/daemon/diffs/comments",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/diffs/comments") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "diff_comment_add",
                    &session.role,
                    "/api/v1/daemon/diffs/comments",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: DiffCommentAddReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid diff comment JSON: {e}"
                    )));
                }
            };
            match add_daemon_diff_comment(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "diff_comment_add",
                        &session.role,
                        "/api/v1/daemon/diffs/comments",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/diffs/comments/resolve") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "diff_comment_resolve",
                    &session.role,
                    "/api/v1/daemon/diffs/comments/resolve",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: DiffCommentResolveReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid diff comment resolve JSON: {e}"
                    )));
                }
            };
            match resolve_daemon_diff_comment(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "diff_comment_resolve",
                        &session.role,
                        "/api/v1/daemon/diffs/comments/resolve",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/models") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(_session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let providers: Vec<_> = crate::ui::OPENCODE_WEB_PROVIDERS
                .iter()
                .map(|(id, category, capabilities)| {
                    json!({
                        "id": id,
                        "category": category,
                        "capabilities": capabilities.split(',').collect::<Vec<_>>(),
                    })
                })
                .collect();
            HttpResponse::json(
                200,
                json!({
                    "count": providers.len(),
                    "providers": providers,
                }),
            )
        }
        ("GET", "/api/v1/daemon/settings") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(_session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let categories: Vec<_> = crate::ui::OPENCODE_WEB_SETTINGS_CATEGORIES
                .iter()
                .map(|(name, description)| {
                    json!({
                        "name": name,
                        "description": description,
                    })
                })
                .collect();
            let slash_commands: Vec<_> = crate::ui::OPENCODE_WEB_SLASH_COMMANDS
                .iter()
                .map(|(command, description)| {
                    json!({
                        "command": command,
                        "description": description,
                    })
                })
                .collect();
            let mut payload = json!({
                "categories": categories,
                "slash_commands": slash_commands,
                "compaction_buffer_pct": 20,
                "browser_storage_enabled": false,
                "secret_storage": "os_keyring_only",
                "ct_log_leaks": false,
            });
            if let Some(sd) = cfg.state_dir.as_deref()
                && let Ok(settings) = get_daemon_settings(sd)
                && let (Some(dst), Ok(serde_json::Value::Object(src))) =
                    (payload.as_object_mut(), serde_json::to_value(&settings))
            {
                dst.extend(src);
            }
            HttpResponse::json(200, payload)
        }
        ("POST", "/workspace/daemon/chat/select") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let session_id = form.get("session_id").cloned().unwrap_or_default();
            let query = form.get("q").map(String::as_str).unwrap_or("");
            let session_q = form
                .get("session_q")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let show_archived = matches!(
                form.get("show_archived").map(String::as_str),
                Some("1" | "true" | "on")
            );
            let mut daemon = load_daemon(cfg);
            if show_archived
                && let Some(sd) = cfg.state_dir.as_deref()
                && let Ok(rows) = list_daemon_chat_sessions_with_archived(sd, true)
            {
                daemon.chat_sessions = rows;
            }
            if !session_q.is_empty() {
                daemon.chat_sessions.retain(|s| {
                    s.session_id.to_ascii_lowercase().contains(&session_q)
                        || s.title.to_ascii_lowercase().contains(&session_q)
                        || s.agent_mode.to_ascii_lowercase().contains(&session_q)
                        || s.repo_id.to_ascii_lowercase().contains(&session_q)
                });
            }
            let active_detail = cfg
                .state_dir
                .as_deref()
                .and_then(|sd| get_daemon_chat_session(sd, &ChatSessionIdReq { session_id }).ok());
            let is_operator = session.role == "Operator";
            let cur_dir_esc = crate::ui::html_escape(dir);
            let tok_esc = crate::ui::html_escape(token);
            let html = crate::ui::render_opencode_hub_live(
                &daemon,
                active_detail.as_ref(),
                query,
                &tok_esc,
                &cur_dir_esc,
                is_operator,
            );
            HttpResponse::html(
                200,
                format!(
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Chat Timeline</title></head><body>{html}</body></html>"
                ),
            )
        }
        ("POST", "/workspace/daemon/pins/move") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can reorder pinned sessions.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let session_id = form.get("session_id").cloned().unwrap_or_default();
            let direction = form.get("direction").map(String::as_str).unwrap_or("up");
            let notice = match cfg.state_dir.as_deref() {
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
                Some(sd) => match sync_daemon_pins(sd, &PinSyncReq::default()) {
                    Ok(cur) => {
                        let mut next = cur.pinned_ids;
                        if let Some(pos) = next.iter().position(|id| id == &session_id) {
                            if direction == "down" && pos + 1 < next.len() {
                                next.swap(pos, pos + 1);
                            } else if direction != "down" && pos > 0 {
                                next.swap(pos - 1, pos);
                            }
                        }
                        match sync_daemon_pins(
                            sd,
                            &PinSyncReq {
                                action: PinSyncAction::Replace,
                                session_ids: next,
                            },
                        ) {
                            Ok(r) => (
                                "alert-ok",
                                format!("Reordered pins ({} total).", r.pinned_ids.len()),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    Err(e) => ("alert-bad", e.to_string()),
                },
            };
            render_ws_html(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
            )
        }
        ("POST", "/workspace/daemon/chat/create")
        | ("POST", "/workspace/daemon/chat/update")
        | ("POST", "/workspace/daemon/chat/prompt")
        | ("POST", "/workspace/daemon/chat/btw")
        | ("POST", "/workspace/daemon/chat/revert")
        | ("POST", "/workspace/daemon/chat/compact")
        | ("POST", "/workspace/daemon/chat/interrupt")
        | ("POST", "/workspace/daemon/chat/delete")
        | ("POST", "/workspace/daemon/chat/export")
        | ("POST", "/workspace/daemon/chat/move")
        | ("POST", "/workspace/daemon/chat/import")
        | ("POST", "/workspace/daemon/chat/inbox/cancel")
        | ("POST", "/workspace/daemon/pins/sync")
        | ("POST", "/workspace/daemon/diff-comments/add")
        | ("POST", "/workspace/daemon/diff-comments/resolve")
        | ("POST", "/workspace/daemon/machines/manage")
        | ("POST", "/workspace/daemon/voice/session")
        | ("POST", "/workspace/daemon/auth/provider")
        | ("POST", "/workspace/daemon/subagents/spawn")
        | ("POST", "/workspace/daemon/subagents/message")
        | ("POST", "/workspace/daemon/subagents/kill")
        | ("POST", "/workspace/daemon/schedules/create")
        | ("POST", "/workspace/daemon/schedules/toggle")
        | ("POST", "/workspace/daemon/schedules/run-now")
        | ("POST", "/workspace/daemon/schedules/delete")
        | ("POST", "/workspace/daemon/learn/draft")
        | ("POST", "/workspace/daemon/learn/apply")
        | ("POST", "/workspace/daemon/browser/open")
        | ("POST", "/workspace/daemon/browser/navigate")
        | ("POST", "/workspace/daemon/browser/snapshot")
        | ("POST", "/workspace/daemon/browser/act")
        | ("POST", "/workspace/daemon/browser/add-to-chat")
        | ("POST", "/workspace/daemon/browser/logs")
        | ("POST", "/workspace/daemon/fork")
        | ("POST", "/workspace/daemon/question/answer")
        | ("POST", "/workspace/daemon/settings")
        | ("POST", "/workspace/daemon/pool/action")
        | ("POST", "/workspace/daemon/plugins/approve")
        | ("POST", "/workspace/daemon/plugins/enable")
        | ("POST", "/workspace/daemon/plugins/disable")
        | ("POST", "/workspace/daemon/plugins/revoke")
        | ("POST", "/workspace/daemon/plugins/remove") => {
            let form = parse_form(&req.body);
            let Some(token) = form.get("session_token").map(String::as_str) else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Missing session token."),
                );
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::html(
                    401,
                    render_error_page(cfg.egress, "SRX-WEB-E03", "Invalid or revoked session."),
                );
            };
            if session.role != "Operator" {
                return HttpResponse::html(
                    403,
                    render_error_page(
                        cfg.egress,
                        "SRX-WEB-E05",
                        "Only Operator sessions can mutate OpenCode workbench state.",
                    ),
                );
            }
            let dir = form.get("dir").map(String::as_str).unwrap_or("");
            let entries = load_dir_entries(cfg, dir).unwrap_or_default();
            let probe = PolicyProbeInput::default();
            let mut captured_browser_snapshot: Option<srx_proto::BrowserSnapshotPayload> = None;
            let notice: (&str, String) = match cfg.state_dir.as_deref() {
                None => ("alert-warn", "No --state-dir configured.".to_owned()),
                Some(sd) => match req.path.as_str() {
                    "/workspace/daemon/chat/create" => {
                        let agent_mode = form
                            .get("agent_mode")
                            .cloned()
                            .unwrap_or_else(|| "Build".to_owned());
                        let parent_session_id = form
                            .get("parent_session_id")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        match create_daemon_chat_session(
                            sd,
                            &ChatSessionCreateReq {
                                agent_mode: Some(agent_mode),
                                parent_session_id: parent_session_id.clone(),
                                ..ChatSessionCreateReq::default()
                            },
                        ) {
                            Ok(s) => {
                                let msg = if let Some(parent) = parent_session_id {
                                    format!("Forked chat session {} from {parent}.", s.session_id)
                                } else {
                                    format!("Created chat session {}.", s.session_id)
                                };
                                ("alert-ok", msg)
                            }
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/update" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        let title = form
                            .get("title")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        let archived = match form.get("archived").map(String::as_str) {
                            Some("true" | "1") => Some(true),
                            Some("false" | "0") => Some(false),
                            _ => None,
                        };
                        let agent_mode = form
                            .get("agent_mode")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        match update_daemon_chat_session(
                            sd,
                            &ChatSessionUpdateReq {
                                session_id,
                                title,
                                archived,
                                agent_mode,
                            },
                        ) {
                            Ok(s) => (
                                "alert-ok",
                                format!(
                                    "Updated session {} (title=\"{}\", archived={}, mode={}).",
                                    s.session_id, s.title, s.archived, s.agent_mode
                                ),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/prompt" | "/workspace/daemon/chat/btw" => {
                        let is_btw = req.path == "/workspace/daemon/chat/btw";
                        let delivery = if form.get("delivery").map(String::as_str) == Some("queue")
                        {
                            InboxDeliveryMode::Queue
                        } else {
                            InboxDeliveryMode::Steer
                        };
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        let prompt = form.get("prompt").cloned().unwrap_or_default();
                        let agent_mode = form
                            .get("agent_mode")
                            .cloned()
                            .unwrap_or_else(|| "Build".to_owned());
                        let model_id = form
                            .get("model_id")
                            .cloned()
                            .filter(|s| !s.trim().is_empty());
                        match send_daemon_chat_prompt(
                            sd,
                            &ChatPromptReq {
                                session_id,
                                prompt,
                                delivery,
                                agent_mode,
                                model_id,
                                attachments: Vec::new(),
                                btw: is_btw,
                            },
                        ) {
                            Ok(r) => (
                                "alert-ok",
                                if r.btw {
                                    format!("/btw answer: {}", r.assistant_text)
                                } else {
                                    format!("Prompt sent ({:?}): {}", delivery, r.assistant_text)
                                },
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/revert" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        let phase = match form.get("phase").map(String::as_str) {
                            Some("stage") => RevertPhaseDto::Stage,
                            Some("clear") => RevertPhaseDto::Clear,
                            Some("commit") => RevertPhaseDto::Commit,
                            Some("redo") => RevertPhaseDto::Redo,
                            _ => RevertPhaseDto::Undo,
                        };
                        match revert_daemon_chat(
                            sd,
                            &ChatRevertReq {
                                session_id,
                                phase,
                                target_node_id: None,
                                expected_worktree_digest: None,
                            },
                        ) {
                            Ok(r) => ("alert-ok", format!("Revert completed: phase={}.", r.phase)),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/compact" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        match compact_daemon_chat(
                            sd,
                            &ChatCompactReq {
                                session_id,
                                target_ratio_pct: None,
                            },
                        ) {
                            Ok(r) => ("alert-ok", format!("Compacted session {}.", r.session_id)),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/pins/sync" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        let action = if form.get("action").map(String::as_str) == Some("replace") {
                            PinSyncAction::Replace
                        } else {
                            PinSyncAction::Toggle
                        };
                        match sync_daemon_pins(
                            sd,
                            &PinSyncReq {
                                action,
                                session_ids: vec![session_id],
                            },
                        ) {
                            Ok(r) => (
                                "alert-ok",
                                format!("Synced pins: {} pinned.", r.pinned_ids.len()),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/diff-comments/add" => {
                        let file_path = form.get("file_path").cloned().unwrap_or_default();
                        let line_start = form
                            .get("line_start")
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(1);
                        let line_end = form
                            .get("line_end")
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(line_start);
                        let body = form.get("body").cloned().unwrap_or_default();
                        match add_daemon_diff_comment(
                            sd,
                            &DiffCommentAddReq {
                                worktree_id: None,
                                file_path,
                                content_hash: "0".repeat(64),
                                line_start,
                                line_end,
                                author: session.sas_code.clone(),
                                body,
                                session_id: None,
                            },
                        ) {
                            Ok(c) => (
                                "alert-ok",
                                format!("Added diff comment {}.", c.annotation_id),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/diff-comments/resolve" => {
                        let annotation_id = form.get("annotation_id").cloned().unwrap_or_default();
                        let resolved = matches!(
                            form.get("resolved").map(String::as_str),
                            Some("true") | Some("1")
                        );
                        match resolve_daemon_diff_comment(
                            sd,
                            &DiffCommentResolveReq {
                                annotation_id: annotation_id.clone(),
                                resolved,
                            },
                        ) {
                            Ok(r) => {
                                let verb = if r.resolved { "Resolved" } else { "Reopened" };
                                (
                                    "alert-ok",
                                    format!("{verb} diff comment {}.", r.annotation_id),
                                )
                            }
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/interrupt" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        match interrupt_daemon_chat(
                            sd,
                            &ChatSessionIdReq {
                                session_id: session_id.clone(),
                            },
                        ) {
                            Ok(()) => ("alert-ok", format!("Interrupted session {session_id}.")),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/delete" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        match delete_daemon_chat(
                            sd,
                            &ChatSessionIdReq {
                                session_id: session_id.clone(),
                            },
                        ) {
                            Ok(()) => ("alert-ok", format!("Archived session {session_id}.")),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/export" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        match export_daemon_chat(sd, &ChatSessionIdReq { session_id }) {
                            Ok(exp) => (
                                "alert-ok",
                                format!(
                                    "Exported sanitized session ({} nodes, sha256={}).",
                                    exp.nodes.len(),
                                    exp.sha256_hex
                                ),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/chat/move" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        let target_repo_id = form
                            .get("target_repo_id")
                            .cloned()
                            .unwrap_or_default()
                            .trim()
                            .to_owned();
                        if target_repo_id.is_empty() {
                            ("alert-bad", "target_repo_id cannot be empty.".to_owned())
                        } else {
                            match move_daemon_chat(
                                sd,
                                &ChatSessionMoveReq {
                                    session_id: session_id.clone(),
                                    target_repo_id: target_repo_id.clone(),
                                },
                            ) {
                                Ok(moved) => (
                                    "alert-ok",
                                    format!(
                                        "Moved session {session_id} to {target_repo_id} (moved={moved})."
                                    ),
                                ),
                                Err(e) => ("alert-bad", e.to_string()),
                            }
                        }
                    }
                    "/workspace/daemon/chat/import" => {
                        const MAX_WEB_IMPORT_BYTES: usize = 256 * 1024;
                        let raw_json = form.get("snapshot_json").cloned().unwrap_or_default();
                        if raw_json.len() > MAX_WEB_IMPORT_BYTES {
                            (
                                "alert-bad",
                                "Snapshot exceeds 256 KiB import limit.".to_owned(),
                            )
                        } else {
                            match serde_json::from_str::<ChatSessionExportResp>(&raw_json) {
                                Ok(snapshot) => match import_daemon_chat(sd, &snapshot) {
                                    Ok(rec) => (
                                        "alert-ok",
                                        format!(
                                            "Imported session {} (repo={}).",
                                            rec.session_id, rec.repo_id
                                        ),
                                    ),
                                    Err(e) => ("alert-bad", e.to_string()),
                                },
                                Err(e) => ("alert-bad", format!("Invalid snapshot JSON: {e}")),
                            }
                        }
                    }
                    "/workspace/daemon/chat/inbox/cancel" => {
                        let session_id = form.get("session_id").cloned().unwrap_or_default();
                        let inbox_id_raw = form.get("inbox_id").cloned().unwrap_or_default();
                        match inbox_id_raw.trim().parse::<i64>() {
                            Ok(inbox_id) => match cancel_daemon_chat_inbox(
                                sd,
                                &ChatInboxCancelReq {
                                    session_id: session_id.clone(),
                                    inbox_id,
                                },
                            ) {
                                Ok(cancelled) => (
                                    "alert-ok",
                                    format!(
                                        "Cancelled inbox item {inbox_id} for {session_id} (cancelled={cancelled})."
                                    ),
                                ),
                                Err(e) => ("alert-bad", e.to_string()),
                            },
                            Err(_) => ("alert-bad", "inbox_id must be an integer.".to_owned()),
                        }
                    }
                    "/workspace/daemon/subagents/spawn" => {
                        let type_name = form
                            .get("type_name")
                            .cloned()
                            .unwrap_or_else(|| "research".to_owned());
                        let role = form
                            .get("role")
                            .cloned()
                            .unwrap_or_else(|| "Researcher".to_owned());
                        let prompt = form.get("prompt").cloned().unwrap_or_default();
                        match spawn_daemon_subagent(
                            sd,
                            &SubagentSpawnReq {
                                type_name,
                                role,
                                prompt,
                                workspace_mode: Some("inherit".to_owned()),
                            },
                        ) {
                            Ok(sa) => (
                                "alert-ok",
                                format!("Spawned subagent {}.", sa.conversation_id),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/subagents/message" => {
                        let conversation_id =
                            form.get("conversation_id").cloned().unwrap_or_default();
                        let message = form.get("message").cloned().unwrap_or_default();
                        match message_daemon_subagent(
                            sd,
                            &SubagentMessageReq {
                                conversation_id,
                                message,
                            },
                        ) {
                            Ok(r) => (
                                "alert-ok",
                                format!(
                                    "Delivered to {} (inbox={}).",
                                    r.conversation_id, r.inbox_len
                                ),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/subagents/kill" => {
                        let conversation_id = form
                            .get("conversation_id")
                            .filter(|s| !s.is_empty())
                            .cloned();
                        let kill_all = conversation_id.is_none();
                        match kill_daemon_subagent(
                            sd,
                            &SubagentKillReq {
                                conversation_id,
                                kill_all,
                            },
                        ) {
                            Ok(r) => (
                                "alert-ok",
                                format!("Killed {} subagent(s).", r.killed_count),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/schedules/create" => {
                        let cron_expr = form
                            .get("cron_expr")
                            .filter(|s| !s.trim().is_empty())
                            .cloned();
                        let prompt_text = form.get("prompt_text").cloned().unwrap_or_default();
                        match create_daemon_schedule(
                            sd,
                            &ScheduleCreateReq {
                                repo_root: form
                                    .get("repo_root")
                                    .cloned()
                                    .unwrap_or_else(|| ".".to_owned()),
                                cron_expr,
                                one_shot_delay_secs: None,
                                prompt_text,
                                autonomy_mode: None,
                                egress_tier: None,
                                enabled: true,
                            },
                        ) {
                            Ok(s) => ("alert-ok", format!("Created schedule {}.", s.automation_id)),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/schedules/toggle" => {
                        let automation_id = form.get("id").cloned().unwrap_or_default();
                        let enabled = form.get("enabled").is_some_and(|v| v == "1" || v == "true");
                        match toggle_daemon_schedule(
                            sd,
                            &ScheduleToggleReq {
                                automation_id,
                                enabled,
                            },
                        ) {
                            Ok(s) => (
                                "alert-ok",
                                format!("Schedule {} enabled={}.", s.automation_id, s.enabled),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/schedules/run-now" => {
                        let automation_id = form.get("id").cloned().unwrap_or_default();
                        match run_daemon_schedule_now(sd, &ScheduleIdReq { automation_id }) {
                            Ok(s) => (
                                "alert-ok",
                                format!("Triggered schedule {}.", s.automation_id),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/schedules/delete" => {
                        let automation_id = form.get("id").cloned().unwrap_or_default();
                        match delete_daemon_schedule(sd, &ScheduleIdReq { automation_id }) {
                            Ok(_) => ("alert-ok", "Deleted schedule.".to_owned()),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/learn/draft" => {
                        let kind = form
                            .get("kind")
                            .cloned()
                            .unwrap_or_else(|| "rule".to_owned());
                        let slug = form.get("slug").cloned().unwrap_or_default();
                        let title = slug.replace('-', " ");
                        let body = form.get("body").cloned().unwrap_or_default();
                        match draft_daemon_learn(
                            sd,
                            &LearnDraftReq {
                                kind,
                                slug,
                                title,
                                body,
                            },
                        ) {
                            Ok(d) => (
                                "alert-ok",
                                format!(
                                    "Drafted {} (sha256={}).",
                                    d.target_rel_path,
                                    &d.content_sha256_hex[..d.content_sha256_hex.len().min(12)]
                                ),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/learn/apply" => {
                        let kind = form
                            .get("kind")
                            .cloned()
                            .unwrap_or_else(|| "rule".to_owned());
                        let slug = form.get("slug").cloned().unwrap_or_default();
                        let markdown = form.get("markdown").cloned().unwrap_or_default();
                        let confirmed_sha256_hex = form
                            .get("confirmed_sha256_hex")
                            .cloned()
                            .unwrap_or_default();
                        match apply_daemon_learn(
                            sd,
                            &LearnApplyReq {
                                kind,
                                slug,
                                markdown,
                                confirmed_sha256_hex,
                            },
                        ) {
                            Ok(r) => (
                                "alert-ok",
                                format!("Applied {} ({} B).", r.target_rel_path, r.bytes_written),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/browser/open" => {
                        let profile = form
                            .get("profile")
                            .cloned()
                            .unwrap_or_else(|| "default".to_owned());
                        match browser_daemon_open(
                            sd,
                            &BrowserOpenReq {
                                profile,
                                user_agent_override: None,
                                preview_proxy_only: true,
                                allow_downloads: false,
                            },
                        ) {
                            Ok(_) => ("alert-ok", "Opened isolated browser profile.".to_owned()),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/browser/navigate" => {
                        let profile = form
                            .get("profile")
                            .cloned()
                            .unwrap_or_else(|| "default".to_owned());
                        let url = form.get("url").cloned().unwrap_or_default();
                        match browser_daemon_navigate(
                            sd,
                            &BrowserNavigateReq {
                                profile,
                                url,
                                elements: Vec::new(),
                            },
                        ) {
                            Ok(_) => ("alert-ok", "Browser navigated.".to_owned()),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/browser/snapshot" => {
                        let profile = form
                            .get("profile")
                            .cloned()
                            .unwrap_or_else(|| "default".to_owned());
                        match browser_daemon_snapshot(
                            sd,
                            &BrowserSnapshotReq {
                                profile,
                                max_tokens: 1500,
                            },
                        ) {
                            Ok(s) => {
                                let count = s.elements.len();
                                captured_browser_snapshot = Some(s);
                                ("alert-ok", format!("Snapshot captured ({count} refs)."))
                            }
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/browser/act" => {
                        let profile = form
                            .get("profile")
                            .cloned()
                            .unwrap_or_else(|| "default".to_owned());
                        let handle = form.get("target").cloned().unwrap_or_default();
                        let frame_epoch = form
                            .get("frame_epoch")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        let action_json = form
                            .get("action_json")
                            .cloned()
                            .unwrap_or_else(|| r#"{"kind":"click"}"#.to_owned());
                        match browser_daemon_act(
                            sd,
                            &BrowserActReq {
                                profile,
                                target: srx_proto::BrowserElementRefDto {
                                    handle,
                                    frame_epoch,
                                    role: "button".to_owned(),
                                    accessible_name: String::new(),
                                },
                                action_json,
                            },
                        ) {
                            Ok(_) => ("alert-ok", "Browser action executed.".to_owned()),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/browser/add-to-chat" => {
                        let profile = form
                            .get("profile")
                            .cloned()
                            .unwrap_or_else(|| "default".to_owned());
                        let handle = form.get("handle").cloned().unwrap_or_default();
                        let frame_epoch = form
                            .get("frame_epoch")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        match browser_daemon_add_to_chat(
                            sd,
                            &BrowserAddToChatReq {
                                profile,
                                handle,
                                frame_epoch,
                            },
                        ) {
                            Ok(sel) => {
                                let matcher = LinearSecretMatcher::new();
                                let clean_handle = matcher.redact(&sel.element_handle).0;
                                (
                                    "alert-ok",
                                    format!("Attached browser element {clean_handle} to chat."),
                                )
                            }
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/browser/logs" => {
                        let profile = form
                            .get("profile")
                            .cloned()
                            .unwrap_or_else(|| "default".to_owned());
                        match browser_daemon_logs(sd, &BrowserLogsReq { profile }) {
                            Ok(logs) => (
                                "alert-ok",
                                format!(
                                    "Browser logs: console={} network={}.",
                                    logs.console.len(),
                                    logs.network.len()
                                ),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/fork" => {
                        let session_id = form
                            .get("session_id")
                            .cloned()
                            .unwrap_or_else(|| "active".to_owned());
                        match fork_daemon_session(
                            sd,
                            &SessionForkReq {
                                session_id,
                                turn_index: None,
                                isolated_worktree: false,
                                worktree_slug: None,
                            },
                        ) {
                            Ok(f) => ("alert-ok", format!("Forked session {}.", f.new_session_id)),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/question/answer" => {
                        let matcher = LinearSecretMatcher::new();
                        let question_raw = form.get("question").map(String::as_str).unwrap_or("");
                        let question = matcher.redact(question_raw).0;
                        let mode_raw = form.get("mode").map(String::as_str).unwrap_or("single");
                        let mode = if mode_raw == "multi" {
                            "multi"
                        } else {
                            "single"
                        };
                        let mut selected = Vec::new();
                        let raw_body = String::from_utf8_lossy(&req.body);
                        for pair in raw_body.split('&') {
                            if let Some((k, v)) = pair.split_once('=')
                                && url_decode(k) == "option"
                            {
                                let decoded = url_decode(v);
                                let trimmed = decoded.trim();
                                if !trimmed.is_empty() {
                                    selected.push(matcher.redact(trimmed).0);
                                }
                            }
                        }
                        if let Some(custom) = form
                            .get("custom_answer")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                        {
                            selected.push(matcher.redact(custom).0);
                        }
                        if selected.is_empty() {
                            (
                                "alert-bad",
                                "Select one option or enter a custom answer.".to_owned(),
                            )
                        } else {
                            let chosen = if mode == "single" {
                                selected.into_iter().take(1).collect::<Vec<_>>()
                            } else {
                                selected
                            };
                            let summary = chosen.join(", ");
                            let target = format!("{mode}:{question}");
                            record_audit(
                                auth,
                                now_ns,
                                "question_answer",
                                &session.role,
                                &target,
                                "OK",
                            );
                            (
                                "alert-ok",
                                format!("Recorded answer ({mode}): {summary} for {question}."),
                            )
                        }
                    }
                    "/workspace/daemon/settings" => {
                        let project_scoped = form
                            .get("project_scoped")
                            .is_some_and(|v| v == "1" || v == "true");
                        let sandbox_enabled =
                            form.get("sandbox_enabled").map(|v| v == "1" || v == "true");
                        let parse_opt_bool = |key: &str| {
                            form.get(key)
                                .map(|v| v.trim())
                                .filter(|v| !v.is_empty())
                                .map(|v| v == "1" || v == "true")
                        };
                        let browser_allowlist = form.get("browser_allowlist").and_then(|raw| {
                            let items: Vec<String> = raw
                                .split(',')
                                .take(64)
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                                .collect();
                            (!items.is_empty()).then_some(items)
                        });
                        let req = AntigravitySettingsUpdateReq {
                            active_model: form
                                .get("active_model")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            thinking_level: form
                                .get("thinking_level")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            preset: form.get("preset").filter(|s| !s.is_empty()).cloned(),
                            sandbox_enabled,
                            non_workspace_file_access: form
                                .get("non_workspace_file_access")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            internet_access: form
                                .get("internet_access")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            notifications_enabled: parse_opt_bool("notifications_enabled"),
                            keep_awake: parse_opt_bool("keep_awake"),
                            browser_allowlist,
                            default_thread_provider: form
                                .get("default_thread_provider")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            default_thread_env_mode: form
                                .get("default_thread_env_mode")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            default_prompt_delivery: form
                                .get("default_prompt_delivery")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            auto_checkpoint_per_turn: parse_opt_bool("auto_checkpoint_per_turn"),
                            default_pr_base_branch: form
                                .get("default_pr_base_branch")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            control_plane_port: form
                                .get("control_plane_port")
                                .and_then(|v| v.trim().parse::<u16>().ok()),
                            control_plane_port_offset: form
                                .get("control_plane_port_offset")
                                .and_then(|v| v.trim().parse::<u16>().ok()),
                            t3_untrusted_hooks_blocked: parse_opt_bool(
                                "t3_untrusted_hooks_blocked",
                            ),
                            require_approval_for_new_devices: parse_opt_bool(
                                "require_approval_for_new_devices",
                            ),
                            show_byo_quota_telemetry: parse_opt_bool("show_byo_quota_telemetry"),
                            default_agent_mode: form
                                .get("default_agent_mode")
                                .filter(|s| !s.is_empty())
                                .cloned(),
                            compaction_buffer_pct: form
                                .get("compaction_buffer_pct")
                                .and_then(|v| v.trim().parse::<u8>().ok()),
                            theme_slug: form.get("theme_slug").filter(|s| !s.is_empty()).cloned(),
                            diff_mode: form.get("diff_mode").filter(|s| !s.is_empty()).cloned(),
                            show_thinking: parse_opt_bool("show_thinking"),
                            keymap_mode: form.get("keymap_mode").filter(|s| !s.is_empty()).cloned(),
                            two_phase_revert: parse_opt_bool("two_phase_revert"),
                            voice_safety_gate: parse_opt_bool("voice_safety_gate"),
                            project_scoped,
                            trusted_workspace: !project_scoped,
                            ..AntigravitySettingsUpdateReq::default()
                        };
                        match update_daemon_settings(sd, &req) {
                            Ok(s) => (
                                "alert-ok",
                                format!(
                                    "Saved ADE settings (preset={}, sandbox={}, provider={}, env={}, delivery={}).",
                                    s.preset,
                                    s.sandbox_enabled,
                                    s.default_thread_provider,
                                    s.default_thread_env_mode,
                                    s.default_prompt_delivery
                                ),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/pool/action" => {
                        let action = form
                            .get("action")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .unwrap_or_default();
                        let provider = form
                            .get("provider")
                            .map(|s| s.trim().to_owned())
                            .unwrap_or_default();
                        let account_fp = form
                            .get("account_fp")
                            .map(|s| s.trim().to_owned())
                            .unwrap_or_default();
                        let trust_ring = form
                            .get("trust_ring")
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty());
                        let pool_req = srx_proto::PoolActionReq {
                            action,
                            provider,
                            account_fp,
                            trust_ring,
                            expected_token_epoch: None,
                            surface_kind: Some("web".to_owned()),
                        };
                        match run_daemon_pool_action(sd, &pool_req) {
                            Ok(r) => {
                                record_audit(
                                    auth,
                                    now_ns,
                                    "ssr_pool_action",
                                    &session.role,
                                    &r.account_fp,
                                    "OK",
                                );
                                (
                                    "alert-ok",
                                    format!(
                                        "Pool action '{}' applied to {} (epoch={}, rev={}).",
                                        r.action, r.account_fp, r.token_epoch, r.quota_revision
                                    ),
                                )
                            }
                            Err(e) => {
                                record_audit(
                                    auth,
                                    now_ns,
                                    "ssr_pool_action",
                                    &session.role,
                                    "pool",
                                    "DENY",
                                );
                                ("alert-bad", e.to_string())
                            }
                        }
                    }
                    "/workspace/daemon/plugins/approve" => {
                        let plugin_id = form.get("plugin_id").map(String::as_str).unwrap_or("");
                        let bundle_cas_digest = form
                            .get("bundle_cas_digest")
                            .map(String::as_str)
                            .unwrap_or("");
                        if !is_valid_plugin_id_param(plugin_id) {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_approve",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            ("alert-bad", "Invalid plugin_id.".to_owned())
                        } else if !bundle_cas_digest
                            .strip_prefix("blake3:")
                            .is_some_and(is_lower_hex_64)
                        {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_approve",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            (
                                "alert-bad",
                                "Invalid bundle_cas_digest; expected blake3:<64hex>.".to_owned(),
                            )
                        } else if let Some(ws_dir) = cfg.workspace_dir.as_deref() {
                            let repo_root_hash_hex =
                                sha256_lower_hex(ws_dir.to_string_lossy().as_bytes());
                            let capability_set_sha256 = format!(
                                "sha256:{}",
                                sha256_lower_hex(
                                    format!("{plugin_id}:{bundle_cas_digest}").as_bytes()
                                )
                            );
                            let approve_req = srx_proto::PluginApproveReq {
                                repo_root_hash_hex,
                                plugin_id: plugin_id.to_owned(),
                                bundle_cas_digest: bundle_cas_digest.to_owned(),
                                capability_set_sha256,
                                signer_key_pin: None,
                                approval_surface: srx_proto::SurfaceKind::Web,
                                approved_by: "web-operator".to_owned(),
                                principal_kind: "User".to_owned(),
                            };
                            match approve_daemon_plugin(sd, &approve_req) {
                                Ok(r) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_approve",
                                        &session.role,
                                        &r.plugin_id,
                                        "OK",
                                    );
                                    (
                                        "alert-ok",
                                        format!(
                                            "Approved plugin {} ({}).",
                                            r.plugin_id,
                                            r.state.as_str()
                                        ),
                                    )
                                }
                                Err(e) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_approve",
                                        &session.role,
                                        plugin_id,
                                        "DENY",
                                    );
                                    ("alert-bad", e.to_string())
                                }
                            }
                        } else {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_approve",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            (
                                "alert-bad",
                                "No --workspace directory configured.".to_owned(),
                            )
                        }
                    }
                    "/workspace/daemon/plugins/enable" => {
                        let plugin_id = form.get("plugin_id").map(String::as_str).unwrap_or("");
                        if !is_valid_plugin_id_param(plugin_id) {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_enable",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            ("alert-bad", "Invalid plugin_id.".to_owned())
                        } else {
                            match enable_daemon_plugin(sd, plugin_id) {
                                Ok(r) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_enable",
                                        &session.role,
                                        &r.plugin_id,
                                        "OK",
                                    );
                                    (
                                        "alert-ok",
                                        format!(
                                            "Enabled plugin {} ({}).",
                                            r.plugin_id,
                                            r.state.as_str()
                                        ),
                                    )
                                }
                                Err(e) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_enable",
                                        &session.role,
                                        plugin_id,
                                        "DENY",
                                    );
                                    ("alert-bad", e.to_string())
                                }
                            }
                        }
                    }
                    "/workspace/daemon/plugins/disable" => {
                        let plugin_id = form.get("plugin_id").map(String::as_str).unwrap_or("");
                        if !is_valid_plugin_id_param(plugin_id) {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_disable",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            ("alert-bad", "Invalid plugin_id.".to_owned())
                        } else {
                            match disable_daemon_plugin(sd, plugin_id) {
                                Ok(r) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_disable",
                                        &session.role,
                                        &r.plugin_id,
                                        "OK",
                                    );
                                    (
                                        "alert-ok",
                                        format!(
                                            "Disabled plugin {} ({}).",
                                            r.plugin_id,
                                            r.state.as_str()
                                        ),
                                    )
                                }
                                Err(e) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_disable",
                                        &session.role,
                                        plugin_id,
                                        "DENY",
                                    );
                                    ("alert-bad", e.to_string())
                                }
                            }
                        }
                    }
                    "/workspace/daemon/plugins/revoke" => {
                        let plugin_id = form.get("plugin_id").map(String::as_str).unwrap_or("");
                        let reason = form
                            .get("reason")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("web-ssr-revoke");
                        if !is_valid_plugin_id_param(plugin_id) {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_revoke",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            ("alert-bad", "Invalid plugin_id.".to_owned())
                        } else if reason.len() > 256 || reason.chars().any(|c| c.is_control()) {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_revoke",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            ("alert-bad", "Invalid revoke reason.".to_owned())
                        } else {
                            match revoke_daemon_plugin(sd, plugin_id, reason, 1) {
                                Ok(r) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_revoke",
                                        &session.role,
                                        &r.plugin_id,
                                        "OK",
                                    );
                                    (
                                        "alert-ok",
                                        format!(
                                            "Revoked plugin {} ({}).",
                                            r.plugin_id,
                                            r.state.as_str()
                                        ),
                                    )
                                }
                                Err(e) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_revoke",
                                        &session.role,
                                        plugin_id,
                                        "DENY",
                                    );
                                    ("alert-bad", e.to_string())
                                }
                            }
                        }
                    }
                    "/workspace/daemon/plugins/remove" => {
                        let plugin_id = form.get("plugin_id").map(String::as_str).unwrap_or("");
                        if !is_valid_plugin_id_param(plugin_id) {
                            record_audit(
                                auth,
                                now_ns,
                                "ssr_plugin_remove",
                                &session.role,
                                plugin_id,
                                "DENY",
                            );
                            ("alert-bad", "Invalid plugin_id.".to_owned())
                        } else {
                            match remove_daemon_plugin(sd, plugin_id) {
                                Ok(r) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_remove",
                                        &session.role,
                                        &r.plugin_id,
                                        "OK",
                                    );
                                    (
                                        "alert-ok",
                                        format!(
                                            "Removed plugin {} ({}).",
                                            r.plugin_id,
                                            r.state.as_str()
                                        ),
                                    )
                                }
                                Err(e) => {
                                    record_audit(
                                        auth,
                                        now_ns,
                                        "ssr_plugin_remove",
                                        &session.role,
                                        plugin_id,
                                        "DENY",
                                    );
                                    ("alert-bad", e.to_string())
                                }
                            }
                        }
                    }
                    "/workspace/daemon/voice/session" => {
                        let session_id = form.get("session_id").cloned().filter(|s| !s.is_empty());
                        let transcript = form.get("transcript").cloned().unwrap_or_default();
                        match voice_daemon_session(
                            sd,
                            &srx_proto::VoiceSessionReq {
                                session_id,
                                action: "dictate".to_owned(),
                                transcript_utf8: Some(transcript),
                                audio_digest_hex: None,
                                confidence_bps: 9_500,
                            },
                        ) {
                            Ok(v) => {
                                if let Some(reason) = v.blocked_reason {
                                    ("alert-bad", format!("Voice blocked: {reason}"))
                                } else if v.requires_confirmation {
                                    (
                                        "alert-warn",
                                        format!(
                                            "Voice confirm required: {}",
                                            v.sanitized_transcript
                                        ),
                                    )
                                } else {
                                    (
                                        "alert-ok",
                                        format!("Voice {}: {}", v.status, v.sanitized_transcript),
                                    )
                                }
                            }
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                    "/workspace/daemon/auth/provider" => {
                        let action = form
                            .get("action")
                            .cloned()
                            .unwrap_or_else(|| "list".to_owned());
                        let provider_id = form.get("provider").cloned().filter(|s| !s.is_empty());
                        let account_label = form.get("label").cloned().filter(|s| !s.is_empty());
                        let keyring_ref =
                            form.get("keyring_ref").cloned().filter(|s| !s.is_empty());
                        match auth_daemon_provider(
                            sd,
                            &srx_proto::AuthProviderReq {
                                action,
                                provider_id,
                                account_label,
                                keyring_ref,
                            },
                        ) {
                            Ok(resp) => (
                                "alert-ok",
                                format!(
                                    "Keyring auth {}: {} ref(s).",
                                    resp.status,
                                    resp.accounts.len()
                                ),
                            ),
                            Err(e) => (
                                "alert-bad",
                                crate::daemon::sanitize_terminal_output(&e.to_string()),
                            ),
                        }
                    }
                    _ => {
                        let action = form
                            .get("action")
                            .cloned()
                            .unwrap_or_else(|| "add".to_owned());
                        let label = form.get("label").cloned().unwrap_or_default();
                        let transport = form
                            .get("transport")
                            .cloned()
                            .unwrap_or_else(|| "ssh".to_owned());
                        let host = form.get("host").cloned().unwrap_or_default();
                        match manage_daemon_machine(
                            sd,
                            &MachineManageReq {
                                action,
                                machine_id: None,
                                label,
                                transport,
                                host,
                                user: None,
                            },
                        ) {
                            Ok(list) => (
                                "alert-ok",
                                format!("Machines updated ({} total).", list.len()),
                            ),
                            Err(e) => ("alert-bad", e.to_string()),
                        }
                    }
                },
            };
            render_ws_html_with_browser(
                cfg,
                auth,
                now_ns,
                &session,
                dir,
                &entries,
                None,
                None,
                None,
                None,
                None,
                "",
                false,
                &[],
                &probe,
                None,
                None,
                Some((notice.0, &notice.1)),
                captured_browser_snapshot.as_ref(),
            )
        }
        ("GET", "/api/v1/daemon/machines") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match list_daemon_machines(sd) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "machines_list",
                        &session.role,
                        "/api/v1/daemon/machines",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/machines") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "machines_manage",
                    &session.role,
                    "/api/v1/daemon/machines",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Operator role required.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let payload: MachineManageReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::err_json(&WebError::BadRequest(format!(
                        "Invalid machine JSON: {e}"
                    )));
                }
            };
            match manage_daemon_machine(sd, &payload) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "machines_manage",
                        &session.role,
                        "/api/v1/daemon/machines",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/marketplace/search") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let mq = match parse_market_query(&req.query) {
                Ok(q) => q,
                Err(err) => return HttpResponse::err_json(&err),
            };
            let shard_id = req
                .query
                .get("shard")
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let now_utc_secs = now_ns / 1_000_000_000;
            match resolve_marketplace_page(sd, &mq, shard_id, now_utc_secs) {
                Ok(page) => {
                    record_audit(
                        auth,
                        now_ns,
                        "marketplace_search",
                        &session.role,
                        "/api/v1/marketplace/search",
                        "OK",
                    );
                    HttpResponse::json(200, json!(page))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "marketplace_search",
                        &session.role,
                        "/api/v1/marketplace/search",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/marketplace/shards") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            let now_utc_secs = now_ns / 1_000_000_000;
            #[cfg(unix)]
            if sd.join("client.sock").exists() {
                return match list_daemon_marketplace_shards(sd) {
                    Ok(resp) => {
                        record_audit(
                            auth,
                            now_ns,
                            "marketplace_shards",
                            &session.role,
                            "/api/v1/marketplace/shards",
                            "OK",
                        );
                        HttpResponse::json(200, json!(resp))
                    }
                    Err(err) => {
                        record_audit(
                            auth,
                            now_ns,
                            "marketplace_shards",
                            &session.role,
                            "/api/v1/marketplace/shards",
                            "DENY",
                        );
                        HttpResponse::err_json(&err)
                    }
                };
            }
            match load_verified_hub_snapshot_from_state_dir(sd, now_utc_secs) {
                Ok(verified) => {
                    record_audit(
                        auth,
                        now_ns,
                        "marketplace_shards",
                        &session.role,
                        "/api/v1/marketplace/shards",
                        "OK",
                    );
                    HttpResponse::json(
                        200,
                        json!({
                            "snapshot_version": verified.snapshot.version,
                            "revocation_epoch": verified.revocation.epoch,
                            "shards": verified.snapshot.display_shards,
                        }),
                    )
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "marketplace_shards",
                        &session.role,
                        "/api/v1/marketplace/shards",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/marketplace/search") | ("POST", "/api/v1/marketplace/shards") => {
            record_audit(
                auth,
                now_ns,
                "marketplace_mutation",
                "Client",
                &req.path,
                "DENY",
            );
            HttpResponse::err_json(&WebError::Forbidden(
                "Marketplace API is strictly read-only.".to_owned(),
            ))
        }
        ("POST", "/api/v1/daemon/session/fork") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "session_fork", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can fork sessions.".to_owned(),
                ));
            }
            let parsed: Result<SessionForkReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid session fork JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                fork_daemon_session(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "session_fork",
                        &session.role,
                        &resp.new_session_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "session_fork", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/browser/open") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "browser_open", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can open browser profiles.".to_owned(),
                ));
            }
            let parsed: Result<BrowserOpenReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid browser open JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                browser_daemon_open(sd, &req_body)
            }) {
                Ok(val) => {
                    record_audit(auth, now_ns, "browser_open", &session.role, "browser", "OK");
                    HttpResponse::json(200, val)
                }
                Err(err) => {
                    record_audit(auth, now_ns, "browser_open", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/browser/navigate") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "browser_navigate",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can navigate the browser.".to_owned(),
                ));
            }
            let parsed: Result<BrowserNavigateReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid browser navigate JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                browser_daemon_navigate(sd, &req_body)
            }) {
                Ok(val) => {
                    record_audit(
                        auth,
                        now_ns,
                        "browser_navigate",
                        &session.role,
                        "browser",
                        "OK",
                    );
                    HttpResponse::json(200, val)
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "browser_navigate",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/browser/snapshot") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let parsed: Result<BrowserSnapshotReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid browser snapshot JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                browser_daemon_snapshot(sd, &req_body)
            }) {
                Ok(snap) => HttpResponse::json(200, json!(snap)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/browser/act") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "browser_act", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can invoke browser actions.".to_owned(),
                ));
            }
            let parsed: Result<BrowserActReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid browser act JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                browser_daemon_act(sd, &req_body)
            }) {
                Ok(val) => {
                    record_audit(auth, now_ns, "browser_act", &session.role, "browser", "OK");
                    HttpResponse::json(200, val)
                }
                Err(err) => {
                    record_audit(auth, now_ns, "browser_act", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/browser/add-to-chat") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "browser_add_to_chat",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can attach browser elements.".to_owned(),
                ));
            }
            let parsed: Result<BrowserAddToChatReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| {
                    WebError::BadRequest(format!("Invalid browser add-to-chat JSON: {e}"))
                });
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                browser_daemon_add_to_chat(sd, &req_body)
            }) {
                Ok(sel) => {
                    record_audit(
                        auth,
                        now_ns,
                        "browser_add_to_chat",
                        &session.role,
                        &sel.element_handle,
                        "OK",
                    );
                    HttpResponse::json(200, json!(sel))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "browser_add_to_chat",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/browser/logs") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let parsed: Result<BrowserLogsReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid browser logs JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                browser_daemon_logs(sd, &req_body)
            }) {
                Ok(logs) => HttpResponse::json(200, json!(logs)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("GET", "/api/v1/daemon/subagents") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            if auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_none()
            {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            let Some(sd) = cfg.state_dir.as_deref() else {
                return HttpResponse::err_json(&WebError::BadRequest(
                    "No --state-dir configured.".to_owned(),
                ));
            };
            match list_daemon_subagents(sd) {
                Ok(rows) => HttpResponse::json(200, json!(rows)),
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/daemon/subagents/spawn") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "subagent_spawn", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can spawn subagents.".to_owned(),
                ));
            }
            let parsed: Result<SubagentSpawnReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid subagent spawn JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                spawn_daemon_subagent(sd, &req_body)
            }) {
                Ok(sa) => {
                    record_audit(
                        auth,
                        now_ns,
                        "subagent_spawn",
                        &session.role,
                        &sa.conversation_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(sa))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "subagent_spawn", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/subagents/message") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "subagent_msg", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can message subagents.".to_owned(),
                ));
            }
            let parsed: Result<SubagentMessageReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid subagent message JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                message_daemon_subagent(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "subagent_msg",
                        &session.role,
                        &resp.conversation_id,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "subagent_msg", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/subagents/kill") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "subagent_kill", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can kill subagents.".to_owned(),
                ));
            }
            let parsed: Result<SubagentKillReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid subagent kill JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                kill_daemon_subagent(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "subagent_kill",
                        &session.role,
                        "subagents",
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "subagent_kill", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/learn/draft") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "learn_draft", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can draft /learn artifacts.".to_owned(),
                ));
            }
            let parsed: Result<LearnDraftReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid learn draft JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                draft_daemon_learn(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "learn_draft",
                        &session.role,
                        &resp.target_rel_path,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "learn_draft", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/learn/apply") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(auth, now_ns, "learn_apply", &session.role, "api", "DENY");
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can apply /learn artifacts.".to_owned(),
                ));
            }
            let parsed: Result<LearnApplyReq, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid learn apply JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                apply_daemon_learn(sd, &req_body)
            }) {
                Ok(resp) => {
                    record_audit(
                        auth,
                        now_ns,
                        "learn_apply",
                        &session.role,
                        &resp.target_rel_path,
                        "OK",
                    );
                    HttpResponse::json(200, json!(resp))
                }
                Err(err) => {
                    record_audit(auth, now_ns, "learn_apply", &session.role, "api", "DENY");
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("POST", "/api/v1/daemon/settings") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            if session.role != "Operator" {
                record_audit(
                    auth,
                    now_ns,
                    "settings_update",
                    &session.role,
                    "api",
                    "DENY",
                );
                return HttpResponse::err_json(&WebError::Forbidden(
                    "Only Operator sessions can update ADE settings.".to_owned(),
                ));
            }
            let parsed: Result<AntigravitySettingsUpdateReq, WebError> =
                serde_json::from_slice(&req.body)
                    .map_err(|e| WebError::BadRequest(format!("Invalid settings JSON: {e}")));
            match parsed.and_then(|req_body| {
                let sd = cfg
                    .state_dir
                    .as_deref()
                    .ok_or_else(|| WebError::BadRequest("No --state-dir configured.".to_owned()))?;
                update_daemon_settings(sd, &req_body)
            }) {
                Ok(settings) => {
                    record_audit(
                        auth,
                        now_ns,
                        "settings_update",
                        &session.role,
                        &settings.preset,
                        "OK",
                    );
                    HttpResponse::json(200, json!(settings))
                }
                Err(err) => {
                    record_audit(
                        auth,
                        now_ns,
                        "settings_update",
                        &session.role,
                        "api",
                        "DENY",
                    );
                    HttpResponse::err_json(&err)
                }
            }
        }
        ("GET", "/api/v1/workspace/plan") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let active = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
                .is_some();
            if !active {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            }
            match &cfg.workspace_dir {
                Some(root) => match load_plan_board(root, cfg.egress) {
                    Ok(board) => HttpResponse::json(200, json!(board)),
                    Err(err) => HttpResponse::err_json(&err),
                },
                None => HttpResponse::json(200, json!(WorkspacePlanBoard::default())),
            }
        }
        ("POST", "/api/v1/workspace/invite") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            #[derive(Deserialize)]
            struct InviteBody {
                #[serde(default)]
                role: Option<String>,
                #[serde(default)]
                ttl_secs: Option<u64>,
            }
            let parsed: Result<InviteBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid invite JSON: {e}")));
            let res = parsed.and_then(|ib| {
                let role = match ib.role.as_deref() {
                    Some(raw) => parse_peer_role_strict(raw)?,
                    None => PeerRole::Observer,
                };
                let ttl = ib.ttl_secs.unwrap_or(60);
                let mut a = auth
                    .lock()
                    .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))?;
                a.mint_slug_for_session(token, role, ttl, now_ns)
            });
            match res {
                Ok((slug, expires_ns)) => {
                    record_audit(
                        auth,
                        now_ns,
                        "invite_mint",
                        "Operator",
                        "/api/v1/workspace/invite",
                        "OK",
                    );
                    HttpResponse::json(
                        200,
                        json!({
                            "slug": slug,
                            "handoff_path": format!("/r/{slug}"),
                            "expires_ns": expires_ns,
                        }),
                    )
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/policy/check") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let Some(session) = auth
                .lock()
                .ok()
                .and_then(|mut a| a.get_session(token, now_ns))
            else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Invalid or revoked session token.".to_owned(),
                ));
            };
            #[derive(Deserialize)]
            struct ProbeBody {
                action: String,
                resource_id: String,
                #[serde(default)]
                autonomy: Option<String>,
                #[serde(default)]
                sandbox: Option<String>,
                #[serde(default)]
                tainted: bool,
                #[serde(default)]
                human_approved: bool,
            }
            let parsed: Result<ProbeBody, WebError> = serde_json::from_slice(&req.body)
                .map_err(|e| WebError::BadRequest(format!("Invalid policy JSON: {e}")));
            match parsed.and_then(|p| {
                eval_cedar_probe(
                    &p.action,
                    &p.resource_id,
                    parse_autonomy(p.autonomy.as_deref().unwrap_or("PairXp")),
                    parse_sandbox(p.sandbox.as_deref().unwrap_or("Tier2OsSandbox")),
                    cfg.egress,
                    p.tainted,
                    p.human_approved,
                )
                .map(|dec| (p.action, p.resource_id, dec))
            }) {
                Ok((action, resource_id, dec)) => {
                    let verdict = if dec.cedar_allow && !dec.cedar_forbid {
                        "PERMIT"
                    } else {
                        "FORBID"
                    };
                    record_audit(
                        auth,
                        now_ns,
                        "policy_check",
                        &session.role,
                        &format!("{action} on {resource_id}"),
                        verdict,
                    );
                    HttpResponse::json(200, json!(dec))
                }
                Err(err) => HttpResponse::err_json(&err),
            }
        }
        ("POST", "/api/v1/logout") => {
            let Some(token) = bearer_token(&req.headers) else {
                return HttpResponse::err_json(&WebError::Unauthorized(
                    "Missing Bearer session token.".to_owned(),
                ));
            };
            let revoked = auth.lock().map(|mut a| a.logout(token)).unwrap_or(false);
            if revoked {
                record_audit(auth, now_ns, "logout", "Session", "/api/v1/logout", "OK");
            }
            HttpResponse::json(200, json!({ "revoked": revoked, "zeroized": revoked }))
        }
        _ => dispatch_dynamic(req, &client_ip, now_ns, cfg, auth),
    }
}

fn dispatch_dynamic(
    req: &HttpRequest,
    client_ip: &str,
    now_ns: i64,
    cfg: &WebSecurityConfig,
    auth: &Mutex<WebAuthState>,
) -> HttpResponse {
    if let Some(slug) = req.path.strip_prefix("/r/") {
        if slug.is_empty()
            || slug.len() > 64
            || slug.contains('/')
            || slug.chars().any(|c| c.is_control() || is_bidi_override(c))
        {
            return HttpResponse::err_html(
                cfg.egress,
                &WebError::PairingTicketRejected("Malformed pairing slug.".to_owned()),
            );
        }
        return match req.method.as_str() {
            "GET" => HttpResponse::html(200, render_slug_page(cfg.egress, slug)),
            "POST" => {
                let res = auth
                    .lock()
                    .map_err(|_| WebError::BadRequest("Auth lock poisoned.".to_owned()))
                    .and_then(|mut a| a.claim_slug(slug, client_ip, now_ns));
                match res {
                    Ok(session) => {
                        record_audit(auth, now_ns, "pair_slug", &session.role, "/r/<slug>", "OK");
                        let entries = load_dir_entries(cfg, "").unwrap_or_default();
                        let probe = PolicyProbeInput::default();
                        render_ws_html(
                            cfg,
                            auth,
                            now_ns,
                            &session,
                            "",
                            &entries,
                            None,
                            None,
                            None,
                            None,
                            None,
                            "",
                            false,
                            &[],
                            &probe,
                            None,
                            None,
                            None,
                        )
                    }
                    Err(err) => HttpResponse::err_html(cfg.egress, &err),
                }
            }
            _ => HttpResponse::err_html(
                cfg.egress,
                &WebError::BadRequest("Method not allowed.".to_owned()),
            ),
        };
    }

    if req.method == "GET" && req.path.starts_with("/assets/theme/") {
        return match parse_theme_css_route(&req.path) {
            Some((id, cvd)) => HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/css; charset=utf-8",
                headers: vec![
                    ("X-Content-Type-Options", "nosniff".to_owned()),
                    ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
                    (
                        "Cache-Control",
                        "public, max-age=3600, immutable".to_owned(),
                    ),
                ],
                body: build_theme_css(id, cvd).into_bytes(),
            },
            None => HttpResponse::err_json(&WebError::BadRequest(
                "Unknown theme stylesheet.".to_owned(),
            ))
            .with_status(404),
        };
    }

    if let Some(rel) = req.path.strip_prefix("/assets/")
        && req.method == "GET"
    {
        if let Some(root) = &cfg.root_dir {
            match serve_confined_file(root, &format!("assets/{rel}")) {
                Ok(bytes) => {
                    let content_type = guess_content_type(rel);
                    let cache_control = if rel.starts_with("fonts/")
                        && (rel.ends_with(".woff") || rel.ends_with(".woff2"))
                    {
                        "public, max-age=31536000, immutable"
                    } else {
                        "no-store"
                    };
                    let mut headers = vec![
                        ("X-Content-Type-Options", "nosniff".to_owned()),
                        ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
                        ("Cache-Control", cache_control.to_owned()),
                    ];
                    if content_type == "image/svg+xml" {
                        headers.push((
                            "Content-Security-Policy",
                            "default-src 'none'; style-src 'unsafe-inline'; sandbox".to_owned(),
                        ));
                    }
                    return HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type,
                        headers,
                        body: bytes,
                    };
                }
                Err(err) => return HttpResponse::err_json(&err),
            }
        }
        if rel.contains("..") {
            return HttpResponse::err_json(&WebError::Forbidden(
                "Path traversal rejected.".to_owned(),
            ));
        }
    }

    HttpResponse::err_json(&WebError::BadRequest(format!(
        "Route not found: {} {}",
        req.method, req.path
    )))
    .with_status(404)
}

trait WithStatus {
    fn with_status(self, code: u16) -> Self;
}

impl WithStatus for HttpResponse {
    fn with_status(mut self, code: u16) -> Self {
        self.status = code;
        self.reason = status_reason(code);
        self
    }
}

fn serve_confined_file(root: &Path, rel: &str) -> Result<Vec<u8>, WebError> {
    if rel.chars().any(|c| c.is_control() || is_bidi_override(c))
        || rel.contains('\\')
        || rel.contains('%')
        || rel.starts_with('/')
    {
        return Err(WebError::Forbidden("Invalid asset path.".to_owned()));
    }
    let segments: Vec<&str> = rel.split('/').collect();
    if segments.is_empty() {
        return Err(WebError::Forbidden("Invalid asset path.".to_owned()));
    }
    for segment in &segments {
        if *segment == "." || *segment == ".." || segment.is_empty() {
            return Err(WebError::Forbidden("Path traversal rejected.".to_owned()));
        }
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|_| WebError::Forbidden("Static root directory unavailable.".to_owned()))?;
    let mut cur = canon_root.clone();
    let last_idx = segments.len().saturating_sub(1);
    for (idx, segment) in segments.iter().enumerate() {
        cur.push(segment);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|_| WebError::Forbidden("Asset not found or inaccessible.".to_owned()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(WebError::Forbidden(
                "Asset symlink or non-regular file rejected.".to_owned(),
            ));
        }
        if idx < last_idx {
            if !ft.is_dir() {
                return Err(WebError::Forbidden(
                    "Asset parent path is not a directory.".to_owned(),
                ));
            }
        } else if !ft.is_file() {
            return Err(WebError::Forbidden(
                "Asset symlink or non-regular file rejected.".to_owned(),
            ));
        }
    }
    let canon_target = fs::canonicalize(&cur)
        .map_err(|_| WebError::Forbidden("Asset not found or inaccessible.".to_owned()))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(WebError::Forbidden(
            "Asset escapes confined root directory.".to_owned(),
        ));
    }
    let file = open_regular_nofollow(&canon_target).map_err(|_| {
        WebError::Forbidden("Asset symlink or non-regular file rejected.".to_owned())
    })?;
    let open_meta = file
        .metadata()
        .map_err(|_| WebError::Forbidden("Asset metadata unavailable.".to_owned()))?;
    if !open_meta.file_type().is_file() {
        return Err(WebError::Forbidden(
            "Asset symlink or non-regular file rejected.".to_owned(),
        ));
    }
    if open_meta.len() > MAX_STATIC_ASSET_BYTES {
        return Err(WebError::PayloadTooLarge(
            "Static asset exceeds 16 MiB limit.".to_owned(),
        ));
    }
    let mut buf = Vec::new();
    let limit = MAX_STATIC_ASSET_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_STATIC_ASSET_BYTES {
        return Err(WebError::PayloadTooLarge(
            "Static asset exceeds 16 MiB limit.".to_owned(),
        ));
    }
    Ok(buf)
}

fn build_root_font_face_css(root_dir: Option<&Path>) -> String {
    const MAX_FONT_DIR_SCAN: usize = 256;
    const MAX_FONT_FACE_FILES: usize = 32;
    const MAX_FONT_NAME_BYTES: usize = 128;

    let Some(root) = root_dir else {
        return String::new();
    };
    let Ok(canon_root) = fs::canonicalize(root) else {
        return String::new();
    };
    let assets_dir = canon_root.join("assets");
    let Ok(assets_meta) = fs::symlink_metadata(&assets_dir) else {
        return String::new();
    };
    if assets_meta.file_type().is_symlink() || !assets_meta.file_type().is_dir() {
        return String::new();
    }
    let fonts_dir = assets_dir.join("fonts");
    let Ok(meta) = fs::symlink_metadata(&fonts_dir) else {
        return String::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return String::new();
    }
    let Ok(canon_fonts) = fs::canonicalize(&fonts_dir) else {
        return String::new();
    };
    if !canon_fonts.starts_with(&canon_root) {
        return String::new();
    }
    let Ok(entries) = fs::read_dir(&canon_fonts) else {
        return String::new();
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten().take(MAX_FONT_DIR_SCAN) {
        let path = entry.path();
        let Ok(file_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if file_meta.file_type().is_symlink()
            || !file_meta.file_type().is_file()
            || file_meta.len() == 0
            || file_meta.len() > MAX_STATIC_ASSET_BYTES
        {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.len() > MAX_FONT_NAME_BYTES
            || !name.starts_with("Sharbh")
            || (!name.ends_with(".woff") && !name.ends_with(".woff2"))
            || name.contains("..")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        names.push(name.to_owned());
    }
    names.sort();
    names.truncate(MAX_FONT_FACE_FILES);
    let mut css = String::new();
    for name in names {
        let family = if name.contains("Symbols") {
            "Sharbh Symbols Nerd Font"
        } else {
            "Sharbh Mono Nerd Font"
        };
        let weight = if name.contains("Bold") { 700 } else { 400 };
        let style = if name.contains("Italic") {
            "italic"
        } else {
            "normal"
        };
        let fmt = if name.ends_with(".woff2") {
            "woff2"
        } else {
            "woff"
        };
        css.push_str(&format!(
            "@font-face {{ font-family: \"{family}\"; font-weight: {weight}; font-style: {style}; font-display: swap; src: url('/assets/fonts/{name}') format('{fmt}'); }}\n"
        ));
    }
    css
}

fn guess_content_type(rel: &str) -> &'static str {
    if rel.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if rel.ends_with(".svg") {
        "image/svg+xml"
    } else if rel.ends_with(".jpg") || rel.ends_with(".jpeg") {
        "image/jpeg"
    } else if rel.ends_with(".png") {
        "image/png"
    } else if rel.ends_with(".woff") {
        "font/woff"
    } else if rel.ends_with(".woff2") {
        "font/woff2"
    } else if rel.ends_with(".wasm") {
        "application/wasm"
    } else {
        "application/octet-stream"
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginToggleApiReq {
    plugin_id: String,
}

const fn default_plugin_revoke_epoch() -> u64 {
    1
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginRevokeApiReq {
    plugin_id: String,
    reason: String,
    #[serde(default = "default_plugin_revoke_epoch")]
    epoch: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginApproveApiReq {
    repo_root_hash_hex: String,
    plugin_id: String,
    bundle_cas_digest: String,
    capability_set_sha256: String,
    #[serde(default)]
    signer_key_pin: Option<String>,
}

fn sha256_lower_hex(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const MAX_PLUGIN_SLOT_PAYLOAD_BYTES: usize = 16 * 1024;

fn is_unsafe_drawer_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_valid_drawer_ident(raw: &str, max_len: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_len
        && raw.trim() == raw
        && !raw.chars().any(is_unsafe_drawer_char)
}

fn is_valid_plugin_id_param(plugin_id: &str) -> bool {
    if plugin_id.len() > 128 {
        return false;
    }
    let Some((ns, name)) = plugin_id.split_once('/') else {
        return false;
    };
    if ns.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    [ns, name].into_iter().all(|seg| {
        seg != "."
            && seg != ".."
            && seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
    })
}

fn bearer_token(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_worktree_card_state(raw: &str) -> Result<WorktreeCardState, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "todo" => Ok(WorktreeCardState::Todo),
        "in-progress" | "in_progress" => Ok(WorktreeCardState::InProgress),
        "in-review" | "in_review" => Ok(WorktreeCardState::InReview),
        "completed" | "done" => Ok(WorktreeCardState::Completed),
        other => Err(WebError::BadRequest(format!(
            "Invalid worktree card_state '{other}'."
        ))),
    }
}

fn parse_web_action_risk(raw: &str) -> Result<ActionRisk, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read-only" | "readonly" => Ok(ActionRisk::ReadOnly),
        "local-reversible" => Ok(ActionRisk::LocalReversible),
        "local-state-write" => Ok(ActionRisk::LocalStateWrite),
        "network-read" => Ok(ActionRisk::NetworkRead),
        "external-mutation" => Ok(ActionRisk::ExternalMutation),
        "destructive" | "destructive-or-privilege" => Ok(ActionRisk::DestructiveOrPrivilege),
        other => Err(WebError::BadRequest(format!("Invalid max_risk '{other}'."))),
    }
}

fn parse_fixed_hex<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be {} hex characters.", N * 2));
    }
    let mut out = [0u8; N];
    let raw_bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = core::str::from_utf8(&raw_bytes[idx * 2..idx * 2 + 2])
            .map_err(|_| format!("{field} must be ASCII hex."))?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| format!("{field} must be valid hex."))?;
    }
    if out.iter().all(|&b| b == 0) {
        return Err(format!("{field} must be non-zero."));
    }
    Ok(out)
}

fn parse_form(body: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let text = String::from_utf8_lossy(body);
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn url_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_autonomy(raw: &str) -> AutonomyMode {
    match raw {
        "Manual" => AutonomyMode::Manual,
        "SupervisedWave" => AutonomyMode::SupervisedWave,
        "DarkFactory" => AutonomyMode::DarkFactory,
        _ => AutonomyMode::PairXp,
    }
}

fn parse_sandbox(raw: &str) -> SandboxTier {
    match raw {
        "Tier1MicroVm" => SandboxTier::Tier1MicroVm,
        "Tier3WorktreeOnly" => SandboxTier::Tier3WorktreeOnly,
        _ => SandboxTier::Tier2OsSandbox,
    }
}

fn parse_peer_role(raw: &str) -> PeerRole {
    parse_peer_role_strict(raw).unwrap_or(PeerRole::Observer)
}

fn parse_peer_role_strict(raw: &str) -> Result<PeerRole, WebError> {
    match raw {
        "Operator" => Ok(PeerRole::Operator),
        "Collaborator" => Ok(PeerRole::Collaborator),
        "Observer" => Ok(PeerRole::Observer),
        "KioskViewer" => Ok(PeerRole::KioskViewer),
        other => Err(WebError::BadRequest(format!(
            "Unknown peer role '{other}'."
        ))),
    }
}

fn eval_cedar_probe(
    action: &str,
    resource_id: &str,
    autonomy_mode: AutonomyMode,
    sandbox_tier: SandboxTier,
    egress_tier: EgressTier,
    tainted: bool,
    human_approved: bool,
) -> Result<PolicyDecision, WebError> {
    if action.len() > 256
        || resource_id.len() > 256
        || action.chars().any(char::is_control)
        || resource_id.chars().any(char::is_control)
    {
        return Err(WebError::BadRequest(
            "Policy probe action and resource_id must be <= 256 bytes with no control chars."
                .to_owned(),
        ));
    }
    let engine = CedarPolicyEngine::new([0u8; 32]).map_err(|e| WebError::Policy(e.to_string()))?;
    let resource_type = match action {
        "ForcePush" => "Repo",
        "EgressHttp" | "InjectSecret" => "Endpoint",
        _ => "File",
    };
    let req = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: "web-probe".to_owned(),
        action: action.to_owned(),
        resource_type: resource_type.to_owned(),
        resource_id: resource_id.to_owned(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            agent_mode: AgentMode::Build,
            autonomy_mode,
            sandbox_tier,
            egress_tier,
            tainted_by_untrusted_read: tainted,
            action_consumes_tainted_input: tainted,
            target_is_pinned_llm_provider: false,
            source_trust_rank: if tainted {
                TrustRank::UntrustedExternal
            } else {
                TrustRank::ToolOutput
            },
            action_risk: match action {
                "ReadFile" => ActionRisk::ReadOnly,
                "ForcePush" | "InjectSecret" | "EgressHttp" => ActionRisk::ExternalMutation,
                _ => ActionRisk::LocalStateWrite,
            },
            human_approved,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: false,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Web,
            peer_role: "Operator".to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    };
    engine
        .evaluate(&req, 0)
        .map_err(|e| WebError::Policy(e.to_string()))
}

#[cfg(test)]
mod batch_ae_tests {
    use super::{
        MAX_IDE_IMPORT_FILE_BYTES, is_confined_regular_file, is_valid_plugin_id_param,
        read_confined_workspace_utf8,
    };
    use std::fs;

    #[test]
    fn plugin_id_param_enforces_canonical_namespace_and_name() {
        assert!(is_valid_plugin_id_param("demo/web-e2e"));
        assert!(is_valid_plugin_id_param("acme/lint_1.0"));
        for bad in [
            "",
            "a/b/c",
            "/a",
            "a/",
            "a/..",
            "./a",
            "a/b?x=1",
            "a\\b/c",
            "a/b\u{202E}",
            "DEMO/x",
            "demo/my plugin",
        ] {
            assert!(!is_valid_plugin_id_param(bad), "expected rejection: {bad}");
        }
    }

    #[test]
    fn confined_workspace_reader_rejects_oversize_and_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srx-web-confine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".vscode"))?;
        fs::write(ws.join(".vscode/settings.json"), "{}")?;
        assert!(is_confined_regular_file(&ws, &[".vscode", "settings.json"]));
        assert_eq!(
            read_confined_workspace_utf8(
                &ws,
                &[".vscode", "settings.json"],
                MAX_IDE_IMPORT_FILE_BYTES
            )?,
            Some("{}".to_owned())
        );

        fs::write(
            ws.join(".vscode/big.json"),
            vec![b' '; (MAX_IDE_IMPORT_FILE_BYTES as usize) + 1],
        )?;
        assert!(
            read_confined_workspace_utf8(&ws, &[".vscode", "big.json"], MAX_IDE_IMPORT_FILE_BYTES)
                .is_err()
        );

        #[cfg(unix)]
        {
            let outside = base.join("outside");
            fs::create_dir_all(&outside)?;
            fs::write(outside.join("secret.json"), "{}")?;
            std::os::unix::fs::symlink(outside.join("secret.json"), ws.join(".vscode/link.json"))?;
            assert!(!is_confined_regular_file(&ws, &[".vscode", "link.json"]));
            assert!(
                read_confined_workspace_utf8(
                    &ws,
                    &[".vscode", "link.json"],
                    MAX_IDE_IMPORT_FILE_BYTES
                )
                .is_err()
            );

            std::os::unix::fs::symlink(&outside, ws.join(".srx"))?;
            assert!(!is_confined_regular_file(&ws, &[".srx", "secret.json"]));
            assert!(
                read_confined_workspace_utf8(
                    &ws,
                    &[".srx", "secret.json"],
                    MAX_IDE_IMPORT_FILE_BYTES
                )
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}

impl WebServer {
    /// Persists a dirty web editor buffer through `srx_kit::hotexit` (`4 MiB` compact cap).
    ///
    /// Returns `Ok(false)` when a secret is detected so secret buffers never persist.
    pub fn save_editor_hot_exit(
        hot_exit_dir: &Path,
        profile_path: &str,
        doc_id: &str,
        path: Option<&str>,
        base_blake3_hex: &str,
        delta_bytes: Vec<u8>,
        now_unix_ms: u64,
    ) -> Result<bool, WebError> {
        let matcher = LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } = matcher.scan(&delta_bytes) {
            return Ok(false);
        }
        let manifest = srx_kit::HotExitManifest {
            schema_version: srx_kit::HOT_EXIT_SCHEMA_VERSION,
            profile_hash: srx_kit::profile_hash_8hex(profile_path),
            entries: vec![srx_kit::HotExitDeltaEntry {
                doc_id: doc_id.to_owned(),
                path: path.map(str::to_owned),
                base_blake3_hex: base_blake3_hex.to_owned(),
                delta_bytes,
                updated_unix_ms: now_unix_ms,
            }],
        };
        srx_kit::write_manifest_atomic(
            hot_exit_dir,
            &manifest,
            srx_kit::HOT_EXIT_MAX_BUFFER_COMPACT_BYTES,
        )
        .map_err(|e| WebError::BadRequest(format!("hot-exit write failed: {e}")))?;
        Ok(true)
    }

    /// Restores a web editor hot-exit manifest, quarantining corrupt entries cleanly.
    pub fn restore_editor_hot_exit(
        hot_exit_dir: &Path,
        now_unix_secs: u64,
    ) -> Result<Option<srx_kit::HotExitManifest>, WebError> {
        srx_kit::read_manifest_or_quarantine(hot_exit_dir, now_unix_secs)
            .map_err(|e| WebError::BadRequest(format!("hot-exit read failed: {e}")))
    }
}

#[cfg(test)]
mod editor_web_tests {
    use super::*;

    #[test]
    fn editor_island_route_and_hot_exit_omit_secrets() {
        let html =
            crate::ui::render_editor_island_page(EgressTier::AirgapLocal, Some("src/lib.rs"));
        assert!(html.contains("data-island=\"srx-editor-wasm\""));
        assert!(html.contains("AIRGAP:LOCAL"));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.contains("style=\""));

        let dir = std::env::temp_dir().join(format!("srx-web-hotexit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ok = WebServer::save_editor_hot_exit(
            &dir,
            "/profile/web",
            "doc-1",
            Some("src/lib.rs"),
            &"0".repeat(64),
            b"pub fn hi() {}\n".to_vec(),
            1_700_000_000_000,
        );
        assert!(ok.unwrap_or(false));
        let restored = match WebServer::restore_editor_hot_exit(&dir, 1_700_000_000) {
            Ok(Some(m)) => m,
            Ok(None) => panic!("expected manifest"),
            Err(err) => panic!("restore failed: {err}"),
        };
        assert_eq!(restored.entries.len(), 1);

        let blocked = WebServer::save_editor_hot_exit(
            &dir,
            "/profile/web",
            "doc-2",
            Some("sec.txt"),
            &"0".repeat(64),
            b"ghp_1234567890abcdefghijklmnop".to_vec(),
            1_700_000_000_001,
        );
        assert!(!blocked.unwrap_or(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_font_face_css_enforces_symlink_confinement_and_caps() {
        let base = std::env::temp_dir().join(format!("srx-web-fontcss-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let fonts = root.join("assets").join("fonts");
        let outside = base.join("outside");
        let _ = fs::create_dir_all(&fonts);
        let _ = fs::create_dir_all(&outside);
        let _ = fs::write(fonts.join("SharbhMono.woff"), b"wOFF");
        let _ = fs::write(fonts.join("SharbhEmpty.woff"), b"");
        let _ = fs::write(outside.join("SharbhLeak.woff"), b"wOFF");

        let css = build_root_font_face_css(Some(&root));
        assert!(css.contains("SharbhMono.woff"));
        assert!(!css.contains("SharbhEmpty.woff"));

        for i in 0..40 {
            let _ = fs::write(fonts.join(format!("SharbhFont{i:02}.woff")), b"wOFF");
        }
        let capped = build_root_font_face_css(Some(&root));
        let count = capped.matches("@font-face").count();
        assert_eq!(count, 32);

        #[cfg(unix)]
        {
            let root_link_fonts = base.join("root-link-fonts");
            let _ = fs::create_dir_all(root_link_fonts.join("assets"));
            let _ =
                std::os::unix::fs::symlink(&outside, root_link_fonts.join("assets").join("fonts"));
            assert!(build_root_font_face_css(Some(&root_link_fonts)).is_empty());

            let root_link_assets = base.join("root-link-assets");
            let _ = fs::create_dir_all(&root_link_assets);
            let _ = std::os::unix::fs::symlink(&outside, root_link_assets.join("assets"));
            assert!(build_root_font_face_css(Some(&root_link_assets)).is_empty());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ptc_api_enforces_bearer_operator_role_and_payload_validation() {
        let now_ns = system_now_ns();
        let mut state = WebAuthState::new();
        let ticket = state
            .mint_ticket(60, None, now_ns)
            .unwrap_or_else(|e| panic!("mint ticket: {e}"));
        let op = state
            .claim_ticket(&ticket, "127.0.0.1", None, now_ns)
            .unwrap_or_else(|e| panic!("claim op: {e}"));
        let (viewer_slug, _) = state
            .mint_slug_for_session(
                &op.session_token,
                srx_proto::PeerRole::KioskViewer,
                60,
                now_ns,
            )
            .unwrap_or_else(|e| panic!("mint viewer slug: {e}"));
        let viewer = state
            .claim_slug(&viewer_slug, "127.0.0.1", now_ns)
            .unwrap_or_else(|e| panic!("claim viewer: {e}"));

        let auth = Mutex::new(state);
        let cfg = WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            root_dir: None,
            workspace_dir: None,
            state_dir: None,
            relay_urls: Vec::new(),
            egress: EgressTier::AirgapLocal,
            allow_remote: false,
            surface_config_path: None,
        };
        let peer: SocketAddr = "127.0.0.1:12345"
            .parse()
            .unwrap_or_else(|e| panic!("parse addr: {e}"));
        let make_req = |method: &str, path: &str, token: Option<&str>, body: &[u8]| {
            let mut headers = BTreeMap::new();
            headers.insert("host".to_owned(), "127.0.0.1:8080".to_owned());
            if method == "POST" {
                headers.insert("origin".to_owned(), "http://127.0.0.1:8080".to_owned());
            }
            if let Some(tok) = token {
                headers.insert("authorization".to_owned(), format!("Bearer {tok}"));
            }
            HttpRequest {
                method: method.to_owned(),
                path: path.to_owned(),
                query: BTreeMap::new(),
                headers,
                body: body.to_vec(),
            }
        };

        for (method, path) in [
            ("GET", "/api/v1/ptc/status"),
            ("POST", "/api/v1/ptc/resume"),
            ("POST", "/api/v1/ptc/rollback"),
            ("POST", "/api/v1/ptc/read-span"),
        ] {
            let unauth = dispatch(
                &make_req(method, path, None, b"{}"),
                peer,
                &cfg,
                &auth,
                &[],
                &[],
            );
            assert_eq!(unauth.status, 401, "{method} {path} must require Bearer");

            let denied = dispatch(
                &make_req(method, path, Some(&viewer.session_token), b"{}"),
                peer,
                &cfg,
                &auth,
                &[],
                &[],
            );
            assert_eq!(denied.status, 403, "{method} {path} must reject Viewer/TV");

            let bad = dispatch(
                &make_req(method, path, Some(&op.session_token), b"{invalid"),
                peer,
                &cfg,
                &auth,
                &[],
                &[],
            );
            assert_eq!(
                bad.status, 400,
                "{method} {path} must reject bad input/no state_dir"
            );
        }

        let make_form_req = |path: &str, body: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("host".to_owned(), "127.0.0.1:8080".to_owned());
            headers.insert("origin".to_owned(), "http://127.0.0.1:8080".to_owned());
            headers.insert(
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            );
            HttpRequest {
                method: "POST".to_owned(),
                path: path.to_owned(),
                query: BTreeMap::new(),
                headers,
                body: body.as_bytes().to_vec(),
            }
        };

        for path in [
            "/workspace/daemon/ptc/resume",
            "/workspace/daemon/ptc/rollback",
        ] {
            let unauth = dispatch(&make_form_req(path, ""), peer, &cfg, &auth, &[], &[]);
            assert_eq!(
                unauth.status, 401,
                "{path} must require valid session_token"
            );

            let viewer_body = format!("session_token={}", viewer.session_token);
            let denied = dispatch(
                &make_form_req(path, &viewer_body),
                peer,
                &cfg,
                &auth,
                &[],
                &[],
            );
            assert_eq!(denied.status, 403, "{path} must reject Viewer/TV");

            let op_body = format!(
                "session_token={}&checkpoint_id=bad&handle_json=not-json",
                op.session_token
            );
            let bad_html = dispatch(&make_form_req(path, &op_body), peer, &cfg, &auth, &[], &[]);
            assert_eq!(bad_html.status, 200, "{path} renders workspace notice HTML");
            assert!(
                String::from_utf8_lossy(&bad_html.body).contains("alert-bad"),
                "{path} must emit alert-bad on malformed input"
            );
        }
    }

    #[test]
    fn v040_outliner_routes_enforce_csp_auth_and_kiosk_readonly() {
        let cfg = WebSecurityConfig::default();
        let auth = Mutex::new(WebAuthState::new());
        let peer: SocketAddr = "127.0.0.1:42000".parse().unwrap_or_else(|e| panic!("{e}"));

        // GET /srs and GET /graph return 200 with zero <script> and strict CSP.
        for path in ["/srs", "/graph"] {
            let req = HttpRequest {
                method: "GET".to_owned(),
                path: path.to_owned(),
                query: BTreeMap::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            };
            let resp = dispatch(&req, peer, &cfg, &auth, b"", b"");
            assert_eq!(resp.status, 200, "GET {path} status");
            let body = String::from_utf8_lossy(&resp.body);
            assert!(
                !body.to_ascii_lowercase().contains("<script"),
                "GET {path} JS"
            );
            assert!(
                resp.headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("Content-Security-Policy")
                        && v.contains("script-src 'none'")
                }),
                "GET {path} CSP"
            );
        }

        // Unauthenticated POST /api/v1/outliner/datalog returns 401.
        let unauth_req = HttpRequest {
            method: "POST".to_owned(),
            path: "/api/v1/outliner/datalog".to_owned(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        };
        let unauth_resp = dispatch(&unauth_req, peer, &cfg, &auth, b"", b"");
        assert_eq!(unauth_resp.status, 401);

        // KioskViewer is denied (403) on every mutating v0.4.0 outliner route.
        let kiosk_token = auth
            .lock()
            .unwrap_or_else(|e| panic!("{e}"))
            .insert_test_kiosk_session(system_now_ns());
        for path in [
            "/api/v1/outliner/srs/review",
            "/api/v1/outliner/whiteboard/patch",
            "/api/v1/outliner/pdf/upsert",
        ] {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".to_owned(), format!("Bearer {kiosk_token}"));
            let req = HttpRequest {
                method: "POST".to_owned(),
                path: path.to_owned(),
                query: BTreeMap::new(),
                headers,
                body: b"{}".to_vec(),
            };
            let resp = dispatch(&req, peer, &cfg, &auth, b"", b"");
            assert_eq!(resp.status, 403, "KioskViewer must be forbidden on {path}");
        }
    }
}
