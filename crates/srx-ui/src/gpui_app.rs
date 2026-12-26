//! Native GPUI desktop shell rendered behind the `gpui-native` feature (`ADR-0001`).
//!
//! Connects `DesktopShell` and `DesktopDaemonClient` to native macOS Metal,
//! Linux Wayland/X11, and Windows Direct3D windows through vendored zero-`cbindgen`
//! `gpui_platform_apple` and zero-`option-ext` `zed-font-kit`.

use crate::backend::GpuiSurfaceBackend;
use crate::daemon::{
    DesktopDaemonClient, DesktopLiveAction, DesktopLiveResult, DesktopLiveState, WorkerRequestMeta,
};
use crate::fonts::DesktopFontProfile;
#[cfg(feature = "gpui-native")]
use crate::fonts::{
    default_sidecar_font_dirs, load_verified_sidecar_font_bytes, resolve_desktop_font_profile,
};
use crate::security::PreviewRenderOutput;
use crate::shell::DesktopShell;
use crate::state::{
    DEFAULT_INSPECTOR_WIDTH_PX, DEFAULT_RAIL_WIDTH_PX, DEFAULT_SPLIT_RATIO, MAX_INSPECTOR_WIDTH_PX,
    MAX_RAIL_WIDTH_PX, MAX_SPLIT_RATIO, MIN_INSPECTOR_WIDTH_PX, MIN_RAIL_WIDTH_PX, MIN_SPLIT_RATIO,
    QUOTA_PANEL_FILENAME, QuotaPanelStateV1, SrxCapWriteReport, WORKBENCH_LAYOUT_FILENAME,
    WORKBENCH_LAYOUT_V2_FILENAME, WorkbenchLayoutV1, WorkbenchLayoutV2,
    load_or_default_quota_panel_file, load_or_migrate_workbench_layout_v2, save_quota_panel_file,
    save_workbench_layout_v2,
};
use crate::terminal::{
    DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS, MAX_TERM_COLS, MAX_TERM_ROWS, MIN_TERM_COLS,
    MIN_TERM_ROWS, TerminalScreen, encode_keystroke_with_alt, format_pty_paste,
};
use crate::workspace::{DEFAULT_EDITOR_PAGE_LINES, FilePreviewKind, WorkspaceWorkbenchState};
use crate::zed_ai::{AgentPanelController, EditPredictionController, InlineAssistantController};
use crate::zed_collab::CollabWorkbenchModel;
use crate::zed_delta::{UiDeltaAuthor, ZedDeltaWorkbench};
use crate::zed_runtime::{
    DapBreakpointKind, DapStepAction, DapWorkbenchModel, ExtensionWorkbenchModel,
    RemoteWorkbenchModel, ReplWorkbenchModel,
};
#[cfg(any(feature = "gpui-native", test))]
use gpui::point;
#[cfg(feature = "gpui-native")]
use gpui::{App, TitlebarOptions, WindowBounds, WindowOptions, size};
use gpui::{
    AsyncApp, Bounds, ClipboardItem, Context, FocusHandle, KeyDownEvent, MouseButton,
    MouseMoveEvent, MouseUpEvent, Pixels, PowerMode, Rgba, ScrollHandle, ScrollStrategy,
    SharedString, Subscription, Task, ThermalState, UniformListScrollHandle, WeakEntity, Window,
    WindowBackgroundAppearance, canvas, div, prelude::*, px, relative,
};
use sha2::{Digest, Sha256};
use srx_editor::{KeymapMode, ModalEngine, ModalKey, TextBuffer};
use srx_icons::theme::{Rgba8, ThemeId};
use srx_kit::{
    DiffReviewController, DiffScopeMode, DpadDir, OverlayKind, PacingTier, PartFlushReport,
    PartRegion, PlanDagLayout, PlanProposalReviewModel, RenderBudget, ReviewHunkEntry,
    SurfaceError, SwarmSlashCommand, UiIntent, WorkspaceMode, parse_mermaid_flowchart_to_board,
    parse_swarm_slash_command,
};
use srx_proto::{
    ActionRisk, ApprovalDecideReq, ChangeId, GateResolveReq, GateStatus, IndexStatusResp,
    LoopConfigDto, LoopStartRequest, LoopStartResponse, MapRpcRequest, MapRpcResponse, McpCallReq,
    McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq, McpGrantsListResp, McpProbeReq,
    McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp, PairCreateReq, PairRevokeReq,
    PlanGetRequest, PlanGetResponse, PlanListItem, PlanMutationOp, PlanProposalApplyResponse,
    PlanProposeRequest, ProtoVersion, RelayProbeResp, RelayStatusResp, ReportDraft, ReportKind,
    ReportSymptomKind, ReportValidationResult, RunCreateReq, RunRecord, RunUpdateReq,
    SessionKillReq, SessionReadReq, SessionResizeReq, SessionSpawnReq, SessionWriteReq,
    SurfaceKind, SwarmEventSubscribeRequest, SwarmPushEvent, VerifySelfTestResp, VerifyStatusResp,
    WorkDispatchManifest, WorkDispatchRequest, WorkDispatchResponse, WorkTaskSpec,
    WorktreeApplyPatchReq, WorktreeCardState, WorktreeCardUpdateReq, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeRemoveReq,
};
#[cfg(feature = "gpui-native")]
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

/// Maximum buffered UTF-8 scrollback per PTY session (128 KiB).
pub const MAX_TERMINAL_SCROLLBACK_BYTES: usize = 128 * 1024;
/// Maximum raw unified diff bytes loaded from a worktree (256 KiB).
pub const MAX_WORKTREE_DIFF_BYTES: usize = 256 * 1024;
/// Maximum hunks parsed from a single unified diff payload.
pub const MAX_PARSED_HUNKS: usize = 512;
/// Maximum UTF-8 bytes accepted in a single interactive input buffer (`4 KiB`).
pub const MAX_INPUT_BUF_BYTES: usize = 4_096;
/// Maximum size in bytes read from a single `.vscode/*.json` file during passive import (`256 KiB`).
const MAX_VSCODE_IMPORT_FILE_BYTES: u64 = 256 * 1024;
/// Maximum workspace root directory entries scanned for `*.code-workspace` files.
const MAX_VSCODE_WORKSPACE_SCAN_ENTRIES: usize = 4_096;

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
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
const fn unix_o_nonblock_flag() -> i32 {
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

fn is_non_symlink_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

fn is_non_symlink_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

fn read_vscode_regular_utf8_capped(path: &Path) -> Option<String> {
    use std::io::Read as _;

    let link_meta = std::fs::symlink_metadata(path).ok()?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts.open(path).ok()?;
    let file_meta = file.metadata().ok()?;
    if !file_meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return None;
        }
    }
    let cap = MAX_VSCODE_IMPORT_FILE_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_VSCODE_IMPORT_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Active keyboard input target inside [`SharbhDesktopView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputTarget {
    None,
    QuickOpen,
    WorkspaceSearch,
    EditorFind,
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
}

/// Active center workspace tab inside [`SharbhDesktopView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopTab {
    Board,
    Chat,
    Editor,
    Preview,
    Sessions,
    Diff,
    Roadmap,
    Proposals,
    Approvals,
    Pairing,
    Report,
    Schedules,
    Plugins,
    Browser,
    Eval,
    Settings,
}

impl DesktopTab {
    /// Returns the short UI tab label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Board => "Board",
            Self::Chat => "Chat",
            Self::Editor => "Editor",
            Self::Preview => "Preview",
            Self::Sessions => "Sessions",
            Self::Diff => "Diff",
            Self::Roadmap => "Roadmap",
            Self::Proposals => "Proposals",
            Self::Approvals => "Approvals",
            Self::Pairing => "Pairing",
            Self::Report => "Report",
            Self::Schedules => "Schedules",
            Self::Plugins => "Plugins",
            Self::Browser => "Browser",
            Self::Eval => "Eval",
            Self::Settings => "Settings",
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

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn compute_hunk_change_id(path: &str, text: &str) -> ChangeId {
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

type HunkHeaderMap = BTreeMap<[u8; 16], (String, String)>;

fn parse_unified_diff_with_headers(diff_text: &str) -> (Vec<ReviewHunkEntry>, HunkHeaderMap, bool) {
    let mut hunks = Vec::new();
    let mut headers = BTreeMap::new();
    let mut truncated_hunks = false;
    let mut current_path = "unknown".to_owned();
    let mut current_old_hdr = "--- a/unknown".to_owned();
    let mut current_new_hdr = "+++ b/unknown".to_owned();
    let mut current_lines: Vec<&str> = Vec::new();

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
            let mut parts = rest.split_whitespace();
            if let Some(a_part) = parts.next() {
                current_old_hdr = format!("--- {a_part}");
            }
            if let Some(b_part) = parts.next() {
                current_new_hdr = format!("+++ {b_part}");
                current_path = b_part.strip_prefix("b/").unwrap_or(b_part).to_owned();
            }
        } else if line.starts_with("--- ") {
            current_old_hdr = line.to_owned();
        } else if let Some(rest) = line.strip_prefix("+++ ") {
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
            current_lines.push(line);
        } else if !current_lines.is_empty()
            && (line.starts_with('+')
                || line.starts_with('-')
                || line.starts_with(' ')
                || line.starts_with('\\'))
        {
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

/// Returns the active native GPUI backend label for the current target OS.
pub const fn native_backend_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "gpui-metal"
    } else if cfg!(target_os = "windows") {
        "gpui-d3d11"
    } else {
        "gpui-vulkan"
    }
}

/// Center stage split layout mode in the ORCA + Zed workbench.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CenterSplitMode {
    #[default]
    SideBySide,
    Stacked,
    CodeOnly,
    TerminalOnly,
}

/// Active tab inside the collapsible right inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InspectorTab {
    #[default]
    Approvals,
    Diff,
    Plan,
    Agents,
    Debug,
    Tests,
    Notebooks,
    Plugins,
    BlockStack,
}

/// Active tab inside the bottom workbench drawer (`Terminal`, `Problems`, `Output`, `Debug Console`, `Tasks`, `Processes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BottomDrawerTab {
    #[default]
    Terminal,
    Problems,
    Output,
    DebugConsole,
    Tasks,
    Processes,
}

/// Active section inside the `Settings` modal overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsSection {
    #[default]
    Appearance,
    Editor,
    Agent,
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

/// Zero-dependency async wakeup flag signaled by [`crate::daemon::DaemonWorker`].
#[derive(Default)]
struct WakeupFlag {
    state: std::sync::Mutex<(bool, Option<std::task::Waker>)>,
}

impl WakeupFlag {
    fn notify(&self) {
        let waker = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            guard.1.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn wait(&self) -> WakeupFuture<'_> {
        WakeupFuture { flag: self }
    }
}

struct WakeupFuture<'a> {
    flag: &'a WakeupFlag,
}

impl std::future::Future for WakeupFuture<'_> {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let mut guard = self.flag.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0 {
            guard.0 = false;
            guard.1 = None;
            std::task::Poll::Ready(())
        } else {
            guard.1 = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }
}

type BgIpcApplyFn = Box<dyn FnOnce(&mut SharbhDesktopView) + Send + 'static>;
type BgIpcTask = Box<dyn FnOnce() -> BgIpcApplyFn + Send + 'static>;

const BG_IPC_QUEUE_CAP: usize = 64;

/// Bounded, lazily spawned background IPC dispatcher that runs blocking daemon RPCs
/// off the GPUI UI thread and marshals view mutations back via [`WakeupFlag`].
struct BgIpcDispatcher {
    tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<BgIpcTask>>>,
    apply_tx: std::sync::mpsc::Sender<BgIpcApplyFn>,
    apply_rx: std::sync::Mutex<std::sync::mpsc::Receiver<BgIpcApplyFn>>,
    wakeup: std::sync::Arc<WakeupFlag>,
}

impl BgIpcDispatcher {
    fn new(wakeup: std::sync::Arc<WakeupFlag>) -> Self {
        let (apply_tx, apply_rx) = std::sync::mpsc::channel();
        Self {
            tx: std::sync::Mutex::new(None),
            apply_tx,
            apply_rx: std::sync::Mutex::new(apply_rx),
            wakeup,
        }
    }

    fn is_running(&self) -> bool {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn submit(&self, task: BgIpcTask) -> bool {
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let (tx, rx) = std::sync::mpsc::sync_channel::<BgIpcTask>(BG_IPC_QUEUE_CAP);
            let apply_tx = self.apply_tx.clone();
            let wakeup = std::sync::Arc::clone(&self.wakeup);
            let spawned = std::thread::Builder::new()
                .name("srx-ui-bg-ipc".to_owned())
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        let apply = job();
                        if apply_tx.send(apply).is_err() {
                            break;
                        }
                        wakeup.notify();
                    }
                });
            if spawned.is_err() {
                return false;
            }
            *guard = Some(tx);
        }
        match guard.as_ref() {
            Some(tx) => tx.try_send(task).is_ok(),
            None => false,
        }
    }

    fn take_pending(&self) -> Vec<BgIpcApplyFn> {
        let mut out = Vec::new();
        let guard = self.apply_rx.lock().unwrap_or_else(|e| e.into_inner());
        while let Ok(apply) = guard.try_recv() {
            out.push(apply);
        }
        out
    }
}

impl Drop for BgIpcDispatcher {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tx.lock() {
            let _ = guard.take();
        }
    }
}

/// Root GPUI view wrapping [`DesktopShell`] and live `srxd` orchestration actions.
/// Pending confirmation state staged by an `srx://thread/` deep link (`>= 500 ms` dwell).
#[derive(Debug, Clone)]
pub struct PendingThreadJoin {
    pub thread_id: String,
    pub relay_url: String,
    pub opened_at: std::time::Instant,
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
    pub from_account_fp: String,
    pub from_label: String,
    pub to_account_fp: String,
    pub to_label: String,
    pub trigger: String,
    pub dismissed: bool,
}

pub struct SharbhDesktopView {
    pub shell: DesktopShell,
    pub active_tab: DesktopTab,
    pub selected_worktree: Option<String>,
    pub selected_run: Option<String>,
    pub selected_session: Option<String>,
    pub session_cursors: BTreeMap<String, u64>,
    pub terminal_emulators: BTreeMap<String, TerminalScreen>,
    pub terminal_drawer_open: bool,
    pub terminal_drawer_expanded: bool,
    pub sidebar_collapsed: bool,
    pub rail_width_px: f32,
    pub inspector_width_px: f32,
    pub open_tabs: Vec<String>,
    pub center_split: CenterSplitMode,
    pub split_ratio: f32,
    active_resize: Option<crate::gpui::splits::ResizeHandle>,
    resize_origin_px: f32,
    resize_start_val: f32,
    center_stage_size_px: (f32, f32),
    pub inspector_open: bool,
    pub inspector_tab: InspectorTab,
    pub bottom_drawer_tab: BottomDrawerTab,
    pub quota_panel: QuotaPanelStateV1,
    pub quota_override_scope: QuotaOverrideScope,
    pub rotation_notice: Option<RotationNotice>,
    last_active_account: Option<(String, String, String)>,
    pub minimap_visible: bool,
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
    pub last_sublime_import_report: Option<srx_kit::ImportReport>,
    pub ui_density: srx_kit::density::UiDensity,
    pending_deferred_sync: bool,
    pub approval_capsule_open: bool,
    pub approval_esc_hint_visible: bool,
    pub approval_selected: usize,
    approval_dwell_started_at: Option<std::time::Instant>,
    pub ime_state: crate::gpui::input::TextInputImeState,
    pub term_selection: Option<((usize, usize), (usize, usize))>,
    pub term_dragging: bool,
    term_scroll_accum_px: f32,
    last_term_dims: BTreeMap<String, (u16, u16)>,
    pub last_term_bounds: Option<Bounds<Pixels>>,
    last_term_bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>>,
    last_term_metrics_cell: Rc<Cell<(f32, f32)>>,
    term_render_cache: Rc<RefCell<crate::gpui::pty::TerminalRenderCache>>,
    code_decoration_cache: Rc<RefCell<crate::gpui::code::LineDecorationCache>>,
    pending_term_resize_seq: u64,
    pending_term_resize_dims: Option<(String, u16, u16)>,
    term_resize_task: Option<Task<()>>,
    pub terminal_height_px: f32,
    repo_root_hash: [u8; 32],
    daemon_worker: Option<crate::daemon::DaemonWorker>,
    daemon_wakeup: std::sync::Arc<WakeupFlag>,
    bg_ipc: BgIpcDispatcher,
    daemon_req_seq: u64,
    daemon_worker_drain_task: Option<Task<()>>,
    pub raster_cache: crate::media::RasterLruCache,
    raster_decode_task: Option<Task<()>>,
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
    morph_clock_start: std::time::Instant,
    surface_config_path: Option<PathBuf>,
    pub tv_disconnected_secs: u64,
    pub tv_minute_tick: u64,
    prior_input: InputTarget,
    pub streaming_enabled: bool,
    pub stream_poll_count: u64,
    pub selected_hunk_index: usize,
    hunk_headers: HunkHeaderMap,
    last_rejected_patches: Vec<String>,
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
    pub last_mcp_probe: Option<McpProbeResp>,
    pub last_mcp_grants: Vec<McpGrantDto>,
    pub last_mcp_call: Option<McpCallResp>,
    pub active_report_draft: Option<ReportDraft>,
    pub active_report_validation: Option<ReportValidationResult>,
    pub workspace: WorkspaceWorkbenchState,
    pub ag: crate::antigravity::AntigravityDeskState,
    pub oc: crate::opencode_desk::OpenCodeDeskState,
    pub eval_gate: srx_kit::EvalGateView,
    pub zed_agent: AgentPanelController,
    pub zed_prediction: EditPredictionController,
    pub zed_inline: InlineAssistantController,
    pub zed_dap: DapWorkbenchModel,
    pub zed_repl: ReplWorkbenchModel,
    pub zed_remote: RemoteWorkbenchModel,
    pub zed_extensions: ExtensionWorkbenchModel,
    pub zed_collab: CollabWorkbenchModel,
    pub pending_thread_join: Option<PendingThreadJoin>,
    deep_link_guard: crate::security::DeepLinkGuard,
    pub zed_delta: ZedDeltaWorkbench,
    pub active_input: InputTarget,
    pub editor_line_buf: String,
    pub editor_find_buf: String,
    pub session_input_buf: String,
    focus_handle: Option<FocusHandle>,
    pub status_message: String,
    worktree_counter: u32,
    run_counter: u32,
    plan_task_counter: u32,
    zen_saved_sidebar_collapsed: Option<bool>,
    df_saved_chrome: Option<(bool, bool, bool)>,
    pub focus_restore_stack: srx_kit::FocusRestoreStack,
    pub active_drawer_tool: srx_kit::ToolId,
    pub last_bg_tasks: Option<srx_proto::BgTasksSummaryResp>,
    pub last_media_stat: Option<srx_proto::MediaStatRangeResp>,
    pub last_webview_health: Option<srx_proto::WebviewHealthResp>,
    #[allow(dead_code)]
    platform_subscriptions: Vec<Subscription>,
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

    fn with_workspace_inner(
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
        let center_split = CenterSplitMode::CodeOnly;
        let inspector_tab = match layout_v2.active_drawer_tool.as_str() {
            "plugins" => InspectorTab::Plugins,
            "background_tasks" => InspectorTab::Agents,
            "block_stack" => InspectorTab::BlockStack,
            _ => InspectorTab::Diff,
        };
        let bottom_drawer_tab = BottomDrawerTab::Terminal;
        let ag = crate::antigravity::AntigravityDeskState::default().with_aux_pane(false);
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
        let boot_ms = u64::try_from(boot_start.elapsed().as_millis()).unwrap_or(0);
        shell.record_shell_boot_telemetry(boot_ms, boot_ms, layout_migration_outcome);

        Self {
            shell,
            active_tab: DesktopTab::Chat,
            selected_worktree,
            selected_run,
            selected_session,
            session_cursors: BTreeMap::new(),
            terminal_emulators: BTreeMap::new(),
            terminal_drawer_open: layout_v2.terminal_drawer_open,
            terminal_drawer_expanded: false,
            sidebar_collapsed: layout_v2.rail_collapsed,
            rail_width_px: layout_v2.rail_width_px,
            inspector_width_px: layout_v2.drawer_width_px,
            open_tabs: Vec::new(),
            center_split,
            split_ratio: layout_v2.split_ratio,
            active_resize: None,
            resize_origin_px: 0.0,
            resize_start_val: 0.0,
            center_stage_size_px: (900.0, 600.0),
            inspector_open: layout_v2.drawer_open,
            inspector_tab,
            quota_panel,
            quota_override_scope: QuotaOverrideScope::default(),
            rotation_notice: None,
            last_active_account: None,
            bottom_drawer_tab,
            minimap_visible: true,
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
            last_sublime_import_report: None,
            ui_density: if kiosk_tv {
                srx_kit::density::UiDensity::Comfortable
            } else {
                srx_kit::density::UiDensity::Normal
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
            last_mcp_probe: None,
            last_mcp_grants: Vec::new(),
            last_mcp_call: None,
            active_report_draft: None,
            active_report_validation: None,
            workspace,
            ag,
            oc: crate::opencode_desk::OpenCodeDeskState::default(),
            eval_gate: srx_kit::EvalGateView::default(),
            zed_agent: AgentPanelController::default(),
            zed_prediction: EditPredictionController::default(),
            zed_inline: InlineAssistantController::default(),
            zed_dap: DapWorkbenchModel::default(),
            zed_repl: ReplWorkbenchModel::default(),
            zed_remote: RemoteWorkbenchModel::default(),
            zed_extensions: ExtensionWorkbenchModel::default(),
            zed_collab: CollabWorkbenchModel::new("local-peer"),
            pending_thread_join: None,
            deep_link_guard: crate::security::DeepLinkGuard::new(),
            zed_delta,
            active_input: InputTarget::None,
            editor_line_buf: String::new(),
            editor_find_buf: String::new(),
            session_input_buf: String::new(),
            focus_handle: None,
            status_message,
            worktree_counter: 1,
            run_counter: 1,
            plan_task_counter: 1,
            zen_saved_sidebar_collapsed: None,
            df_saved_chrome: None,
            focus_restore_stack: srx_kit::FocusRestoreStack::new(),
            active_drawer_tool: srx_kit::ToolId::Review,
            last_bg_tasks: None,
            last_media_stat: None,
            last_webview_health: None,
            platform_subscriptions: Vec::new(),
        }
    }

    /// Attaches a GPUI [`FocusHandle`] created inside a live window context.
    pub fn set_focus_handle(&mut self, handle: FocusHandle) {
        self.focus_handle = Some(handle);
    }

    /// Toggles collapsed state for an explorer directory path and returns `true` if now collapsed.
    pub fn toggle_dir_collapsed(&mut self, dir: &str) -> bool {
        if self.collapsed_dirs.contains(dir) {
            self.collapsed_dirs.remove(dir);
            false
        } else {
            self.collapsed_dirs.insert(dir.to_owned());
            true
        }
    }

    /// Creates a desktop view with an optional workspace root and verified sidecar font profile.
    pub fn with_workspace_and_fonts(
        state_dir: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
        font_profile: Option<&str>,
        font_dirs: &[PathBuf],
    ) -> Self {
        Self::with_workspace_and_fonts_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            font_profile,
            font_dirs,
            false,
        )
    }

    /// Creates a desktop view with sidecar fonts while deferring daemon and workspace scans off frame 0 (`FF-175`).
    #[allow(clippy::too_many_arguments)]
    pub fn with_workspace_and_fonts_deferred(
        state_dir: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
        font_profile: Option<&str>,
        font_dirs: &[PathBuf],
    ) -> Self {
        Self::with_workspace_and_fonts_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            font_profile,
            font_dirs,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_workspace_and_fonts_inner(
        state_dir: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        kiosk_tv: bool,
        theme_id: ThemeId,
        cvd_safe: bool,
        font_profile: Option<&str>,
        font_dirs: &[PathBuf],
        defer_initial_sync: bool,
    ) -> Self {
        let mut view = Self::with_workspace_inner(
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            cvd_safe,
            defer_initial_sync,
        );
        if let Some(slug) = font_profile {
            let fp = view.shell.apply_font_profile(slug, font_dirs);
            view.status_message = match fp.fallback_reason {
                Some(reason) => format!(
                    "Font: {} (fallback: {})",
                    fp.effective.as_str(),
                    reason.as_str()
                ),
                None => format!(
                    "Font: {} ({} sidecars)",
                    fp.effective.as_str(),
                    fp.sidecar_fonts.len()
                ),
            };
        }
        view.observe_quota_rotation();
        view
    }

    /// Runs deferred initial `sync_daemon()` and `workspace.rescan()` after frame 0 (`FF-175`).
    pub fn run_deferred_initial_sync(&mut self) {
        if !self.pending_deferred_sync {
            return;
        }
        self.pending_deferred_sync = false;
        if self.shell.daemon_state_dir().is_some() {
            match self.shell.sync_daemon() {
                Ok(state) => {
                    self.selected_worktree = state.worktrees.first().map(|w| w.id.clone());
                    self.selected_run = state.runs.first().map(|r| r.id.clone());
                    self.selected_session = state.sessions.first().map(|s| s.session_id.clone());
                    self.status_message = format!(
                        "Synced srxd: {} worktrees, {} sessions.",
                        state.worktrees.len(),
                        state.sessions.len()
                    );
                    self.observe_quota_rotation();
                }
                Err(_) => {
                    self.status_message = "Daemon offline. Click Refresh to retry.".to_owned();
                }
            }
        }
        if self.workspace.root.is_some() {
            match self.workspace.rescan() {
                Ok(count) => {
                    if self.status_message.starts_with("No daemon path set.")
                        || self.status_message.starts_with("Connecting")
                    {
                        self.status_message = format!("Indexed {count} workspace files.");
                    }
                }
                Err(err) => {
                    self.status_message = format!("Workspace scan failed: {err}");
                }
            }
        }
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    /// Returns the effective [`srx_kit::density::DensityResolution`] (TV kiosk locked to `Comfortable`).
    #[must_use]
    pub fn effective_density(&self) -> srx_kit::density::DensityResolution {
        srx_kit::density::resolve_effective_density(
            self.ui_density,
            srx_kit::density::DensitySource::UserGlobal,
            self.shell.is_kiosk_tv(),
            None,
        )
    }

    /// Returns the effective [`srx_kit::density::DensityMetrics`] for layout spacing.
    #[must_use]
    pub fn effective_density_metrics(&self) -> srx_kit::density::DensityMetrics {
        self.effective_density().metrics
    }

    /// Updates [`srx_kit::density::UiDensity`], persists `[surface].density`, and marks layout dirty.
    pub fn set_ui_density(
        &mut self,
        density: srx_kit::density::UiDensity,
    ) -> Result<srx_kit::density::DensityResolution, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.ui_density = density;
        let resolved = srx_kit::density::resolve_effective_density(
            density,
            srx_kit::density::DensitySource::Interactive,
            false,
            None,
        );
        self.persist_surface_preferences();
        self.status_message = format!("Density: {}", resolved.effective.as_str());
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::StatusBar);
        Ok(resolved)
    }

    /// Restores user-global `[surface].density` on boot, locking TV kiosk to `Comfortable`.
    pub fn restore_surface_preferences(&mut self, cfg: srx_kit::UserSurfaceConfig) {
        let requested = cfg.density.unwrap_or(srx_kit::density::UiDensity::Normal);
        let resolved = srx_kit::density::resolve_effective_density(
            requested,
            if cfg.density.is_some() {
                srx_kit::density::DensitySource::UserGlobal
            } else {
                srx_kit::density::DensitySource::Default
            },
            self.shell.is_kiosk_tv(),
            None,
        );
        self.ui_density = resolved.effective;
    }

    /// Returns `(added_lines, removed_lines)` across all loaded review diff hunks.
    #[must_use]
    pub fn diff_line_counts(&self) -> (usize, usize) {
        let mut added = 0usize;
        let mut removed = 0usize;
        for hunk in &self.shell.diff_review.hunks {
            for line in hunk.text.lines() {
                if line.starts_with("+++") || line.starts_with("---") {
                    continue;
                }
                if line.starts_with('+') {
                    added = added.saturating_add(1);
                } else if line.starts_with('-') {
                    removed = removed.saturating_add(1);
                }
            }
        }
        (added, removed)
    }

    /// Returns `true` when the turn-0 self-disappearing starter chips should display.
    #[must_use]
    pub fn turn_zero_starter_chips_visible(&self) -> bool {
        self.ag.thread_cards.len() <= 1 && self.ag.chat_messages.len() <= 1
    }

    /// Handles clicks on the turn-0 starter chips near the centered composer.
    pub fn run_starter_chip_action(&mut self, action: &str) {
        match action {
            "files" => {
                self.sidebar_collapsed = false;
                self.persist_workbench_layout();
                self.status_message = "Opened file explorer.".to_owned();
            }
            "terminal" => {
                self.toggle_terminal_drawer_pill();
            }
            "diff" => {
                self.inspector_open = true;
                self.inspector_tab = InspectorTab::Diff;
                self.persist_workbench_layout();
                self.status_message = "Opened diff review.".to_owned();
            }
            "ide" => {
                self.set_workspace_mode(WorkspaceMode::IdeFull);
                self.select_tab(DesktopTab::Editor);
                self.status_message = "Switched to IDE mode.".to_owned();
            }
            _ => {}
        }
    }

    /// Toggles the terminal drawer from the self-labeled `Term (N)` pill.
    pub fn toggle_terminal_drawer_pill(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks terminal spawn.".to_owned();
            return;
        }
        if self.terminal_drawer_open
            && matches!(self.active_tab, DesktopTab::Editor | DesktopTab::Sessions)
            && self.center_split != CenterSplitMode::CodeOnly
        {
            self.terminal_drawer_open = false;
            self.center_split = CenterSplitMode::CodeOnly;
            self.persist_workbench_layout();
            self.status_message = "Closed terminal drawer.".to_owned();
            return;
        }
        if self.shell.live_state().connected && self.shell.live_state().sessions.is_empty() {
            let _ = self.spawn_shell_session();
        }
        self.terminal_drawer_open = true;
        if self.center_split == CenterSplitMode::CodeOnly {
            self.center_split = CenterSplitMode::SideBySide;
        }
        if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
            self.set_workspace_mode(WorkspaceMode::IdeFull);
        }
        self.active_tab = DesktopTab::Editor;
        if self.selected_session.is_some() {
            self.active_input = InputTarget::TerminalLive;
        }
        self.persist_workbench_layout();
    }

    /// Cycles through built-in desktop font profiles using only privacy-safe enum slugs.
    pub fn cycle_font_profile(&mut self, search_dirs: &[PathBuf]) -> DesktopFontProfile {
        let fp = self.shell.cycle_font_profile(search_dirs);
        self.status_message = match fp.fallback_reason {
            Some(reason) => format!(
                "Font: {} (fallback: {})",
                fp.effective.as_str(),
                reason.as_str()
            ),
            None => format!(
                "Font: {} ({} sidecars)",
                fp.effective.as_str(),
                fp.sidecar_fonts.len()
            ),
        };
        fp.effective
    }

    /// Selects the active center workspace tab.
    pub fn select_tab(&mut self, tab: DesktopTab) {
        self.active_tab = tab;
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
    }

    /// Docks a legacy secondary tab into the unified Inspector or Settings overlay.
    pub fn dock_secondary_tab_to_workbench(&mut self, tab: DesktopTab) -> bool {
        match tab {
            DesktopTab::Diff => {
                self.inspector_open = true;
                self.inspector_tab = InspectorTab::Diff;
                self.select_tab(DesktopTab::Editor);
                true
            }
            DesktopTab::Approvals => {
                self.inspector_open = true;
                self.inspector_tab = InspectorTab::Approvals;
                self.select_tab(DesktopTab::Editor);
                true
            }
            DesktopTab::Proposals | DesktopTab::Roadmap => {
                self.inspector_open = true;
                self.inspector_tab = InspectorTab::Plan;
                self.select_tab(DesktopTab::Editor);
                true
            }
            DesktopTab::Settings => {
                self.open_settings_section(SettingsSection::Appearance);
                self.select_tab(DesktopTab::Editor);
                true
            }
            DesktopTab::Pairing => {
                self.open_settings_section(SettingsSection::Pairing);
                self.select_tab(DesktopTab::Editor);
                true
            }
            DesktopTab::Report => {
                self.open_settings_section(SettingsSection::Report);
                self.select_tab(DesktopTab::Editor);
                true
            }
            _ => false,
        }
    }

    /// Marks one workbench [`PartRegion`] dirty for the next `RenderGuard`-checked flush.
    pub fn mark_region_dirty(&mut self, region: PartRegion) {
        self.shell.mark_part_dirty(region);
    }

    /// Flushes visible dirty workbench regions through [`srx_kit::PartViewHost`] and `RenderGuard`.
    pub fn flush_render_parts(&mut self) -> Result<PartFlushReport, SurfaceError> {
        self.shell.begin_render_cycle();
        let report = self.shell.flush_dirty_parts(&RenderBudget::default())?;
        self.last_part_flush = report;
        Ok(report)
    }

    /// Marks the desktop window dormant (`0 Hz` pacing halt) or active.
    pub fn set_window_dormant(&mut self, dormant: bool) {
        self.window_dormant = dormant;
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    /// Focuses a tile on the read-only TV kiosk wallboard grid (`INV-SURF-10`).
    pub fn focus_tv_tile(&mut self, tile_id: u64) -> bool {
        if self.shell.tv_grid.tiles.iter().any(|t| t.id == tile_id) {
            self.shell.tv_focus = Some(tile_id);
            self.mark_region_dirty(PartRegion::StatusBar);
            true
        } else {
            false
        }
    }

    /// Navigates the read-only TV kiosk wallboard focus one cardinal D-pad step.
    pub fn navigate_tv_dpad(&mut self, dir: DpadDir) -> Option<u64> {
        let _ = self.shell.dispatch_intent(UiIntent::TvNavigate(dir));
        self.mark_region_dirty(PartRegion::StatusBar);
        self.shell.tv_focus
    }

    /// Resolves the active 4-tier [`PacingTier`] (`Dormant0Hz`, `TvWallboard2Hz`, `BackgroundStream15Hz`, `InteractiveNative`).
    pub fn active_pacing_tier(&self) -> PacingTier {
        let dormant =
            self.window_dormant || !self.streaming_enabled || !self.shell.live_state().connected;
        let terminal_visible = self.active_tab == DesktopTab::Sessions || self.terminal_drawer_open;
        let interactive =
            !self.shell.is_kiosk_tv() && terminal_visible && self.selected_session.is_some();
        let background_stream = self.streaming_enabled
            && self.shell.live_state().connected
            && (self.shell.is_kiosk_tv()
                || (terminal_visible && !self.shell.live_state().sessions.is_empty()));
        self.shell.pacing_tier_native(
            dormant,
            interactive,
            background_stream,
            self.shell.host_snapshot.display_refresh_mhz,
        )
    }

    fn morph_now_ms(&self) -> u64 {
        self.morph_clock_start
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    /// Applies live `UiPressurePush` events and computes any cooperative Phase-B yield ack.
    pub fn apply_live_pressure_events(
        &mut self,
        events: &[srx_proto::UiPressurePush],
    ) -> (usize, Option<srx_proto::UiEffectsYieldAck>) {
        let now_ms = self.morph_now_ms();
        let mut applied = 0usize;
        let mut yield_ack = None;
        for ev in events {
            if self
                .shell
                .apply_ui_pressure_push(ev.clone(), now_ms)
                .is_some()
            {
                applied = applied.saturating_add(1);
                let critical = ev.pressure == srx_proto::PressureLevel::Critical;
                let elevated_llm =
                    ev.llm_active && ev.pressure == srx_proto::PressureLevel::Elevated;
                if critical || elevated_llm {
                    let req = srx_proto::UiEffectsYieldRequest {
                        seq: ev.seq,
                        reclaim_offscreen_targets: critical,
                        reason: if ev.llm_active {
                            "llm_pressure".to_owned()
                        } else {
                            "memory_pressure".to_owned()
                        },
                    };
                    yield_ack = Some(self.shell.handle_ui_effects_yield(&req, now_ms));
                }
            }
        }
        if applied > 0 {
            self.mark_region_dirty(PartRegion::StatusBar);
        }
        (applied, yield_ack)
    }

    /// Sets the user-global `config.toml` path used to persist manual morph preferences.
    pub fn set_surface_config_path(&mut self, path: Option<PathBuf>) {
        self.surface_config_path = path;
    }

    fn persist_surface_preferences(&self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(path) = self.surface_config_path.as_deref() else {
            return;
        };
        let profile = if self.shell.morph_slider.auto {
            srx_kit::SurfaceProfilePref::Auto
        } else {
            self.shell.morph_slider.preferred_profile.map_or(
                srx_kit::SurfaceProfilePref::Auto,
                srx_kit::SurfaceProfilePref::Fixed,
            )
        };
        let cfg = srx_kit::UserSurfaceConfig {
            profile: Some(profile),
            level_pct: Some(self.shell.morph_slider.level_pct),
            backdrop_mode: Some(self.shell.host_snapshot.backdrop_mode),
            density: Some(self.ui_density),
        };
        let _ = srx_kit::write_user_surface_config(path, cfg);
    }

    /// Applies a Morph Level Slider update, updates status text, and persists `[surface]`.
    pub fn apply_morph_slider_change(
        &mut self,
        auto: bool,
        level_pct: u8,
        preferred_profile: Option<srx_proto::FidelityProfile>,
    ) {
        let now_ms = self.morph_now_ms();
        let res = self
            .shell
            .set_morph_slider(auto, level_pct, preferred_profile, now_ms)
            .map(|_| ());
        let ok = res.is_ok();
        self.apply_action_status(res);
        self.status_message = self.shell.morph_status_chip(false);
        if ok {
            self.persist_surface_preferences();
        }
    }

    /// Applies a `BackdropMode` update, updates status text, and persists `[surface]`.
    pub fn apply_backdrop_mode_change(&mut self, mode: srx_kit::BackdropMode) {
        let now_ms = self.morph_now_ms();
        let res = self.shell.set_backdrop_mode(mode, now_ms).map(|_| ());
        let ok = res.is_ok();
        self.apply_action_status(res);
        self.status_message = self.shell.morph_status_chip(false);
        if ok {
            self.persist_surface_preferences();
        }
    }

    /// Attaches live GPUI 0.3 display-refresh, thermal, low-power, activation, and visibility observers.
    pub fn attach_native_platform_probes(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let now_ms = self.morph_now_ms();
        if let Some(interval) = window.refresh_interval(cx) {
            self.shell.update_display_refresh_mhz(
                DesktopShell::refresh_mhz_from_interval(interval),
                now_ms,
            );
        }
        self.shell
            .update_platform_thermal_state(map_gpui_thermal(cx.thermal_state()), now_ms);
        let probes = srx_sys::detect_host_probes();
        self.shell.update_platform_accessibility(
            probes.os_reduced_motion,
            probes.os_reduced_transparency,
            now_ms,
        );
        if cx.power_mode() == PowerMode::LowPower {
            self.shell.update_platform_low_power(true, now_ms);
        }
        let weak_display = cx.entity().downgrade();
        let display_sub = window.observe_window_display(move |window, cx| {
            let Some(interval) = window.refresh_interval(cx) else {
                return;
            };
            let mhz = DesktopShell::refresh_mhz_from_interval(interval);
            let _ = weak_display.update(cx, |view, cx| {
                let now_ms = view.morph_now_ms();
                view.shell.update_display_refresh_mhz(mhz, now_ms);
                cx.notify();
            });
        });
        let weak_thermal = cx.entity().downgrade();
        let thermal_sub = cx.on_thermal_state_change(move |cx| {
            let thermal = map_gpui_thermal(cx.thermal_state());
            let low_power = cx.power_mode() == PowerMode::LowPower;
            let _ = weak_thermal.update(cx, |view, cx| {
                let now_ms = view.morph_now_ms();
                view.shell.update_platform_thermal_state(thermal, now_ms);
                view.shell.update_platform_low_power(low_power, now_ms);
                cx.notify();
            });
        });
        let activation_sub = cx.observe_window_activation(window, |view, window, cx| {
            view.set_window_dormant(!window.is_window_active());
            cx.notify();
        });
        let visibility_sub =
            cx.observe_window_visibility(window, |view, visibility, window, cx| {
                let dormant = matches!(visibility, gpui::WindowVisibility::Hidden)
                    || !window.is_window_active();
                view.set_window_dormant(dormant);
                cx.notify();
            });
        self.platform_subscriptions.push(display_sub);
        self.platform_subscriptions.push(thermal_sub);
        self.platform_subscriptions.push(activation_sub);
        self.platform_subscriptions.push(visibility_sub);
    }

    /// Returns a pure-data snapshot of morph fidelity, clamping, probes, and dropped frames.
    pub fn morph_diagnostics_snapshot(&self) -> srx_kit::MorphDiagnosticsSnapshot {
        self.shell.morph_diagnostics_snapshot()
    }

    /// Cycles to the next compiled `srx-icons` schema v2 theme while preserving CVD-safe mode.
    pub fn cycle_theme(&mut self) -> ThemeId {
        let next_idx = (self.shell.theme_id().index() + 1) % ThemeId::ALL.len();
        let next = ThemeId::ALL[next_idx];
        let cvd = self.shell.is_cvd_safe();
        self.shell.set_theme(next, cvd);
        self.status_message = if cvd {
            format!("Theme: {} (CVD)", next.slug())
        } else {
            format!("Theme: {}", next.slug())
        };
        next
    }

    /// Toggles the CVD-safe semantic palette variant for the active theme.
    pub fn toggle_cvd_safe(&mut self) -> bool {
        let next_cvd = !self.shell.is_cvd_safe();
        self.shell.set_theme(self.shell.theme_id(), next_cvd);
        self.status_message = if next_cvd {
            "Palette: CVD-safe enabled.".to_owned()
        } else {
            "Palette: Standard.".to_owned()
        };
        next_cvd
    }

    /// Toggles the workspace layout between `ThreadFirst` and `IdeFull`.
    pub fn toggle_workspace_mode(&mut self) -> WorkspaceMode {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks layout changes.".to_owned();
            return self.shell.layout.mode;
        }
        let next = self.shell.morph_workspace();
        self.status_message = match next {
            WorkspaceMode::ThreadFirst => "Layout: Thread".to_owned(),
            WorkspaceMode::IdeFull => "Layout: IDE".to_owned(),
        };
        next
    }

    /// Sets the target [`WorkspaceMode`] without destroying open tabs, PTYs, or selections.
    pub fn set_workspace_mode(&mut self, mode: WorkspaceMode) -> WorkspaceMode {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks layout changes.".to_owned();
            return self.shell.layout.mode;
        }
        if self.shell.layout.mode != mode {
            let _ = self.shell.morph_workspace();
        }
        self.status_message = match self.shell.layout.mode {
            WorkspaceMode::ThreadFirst => "Layout: Thread".to_owned(),
            WorkspaceMode::IdeFull => "Layout: IDE".to_owned(),
        };
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        self.shell.layout.mode
    }

    /// Forks the active thread at `turn_id`, optionally creating a new linked worktree.
    pub fn fork_thread_at_card(
        &mut self,
        turn_id: u64,
        create_worktree: bool,
    ) -> Result<crate::antigravity::ThreadForkRecord, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (target_wt_id, target_label) = if create_worktree && self.shell.live_state().connected {
            let created = self.create_quick_worktree().is_ok();
            let id = self.selected_worktree.clone();
            let label = if created {
                id.as_deref()
                    .and_then(|wid| {
                        self.shell
                            .live_state()
                            .worktrees
                            .iter()
                            .find(|w| w.id == wid)
                            .map(|w| w.slug.clone())
                    })
                    .unwrap_or_else(|| "new worktree".to_owned())
            } else {
                id.as_deref().unwrap_or("active worktree").to_owned()
            };
            (id, label)
        } else {
            let id = self.selected_worktree.clone();
            let label = id.as_deref().unwrap_or("local branch").to_owned();
            (id, label)
        };
        let record = self
            .ag
            .fork_thread_at(turn_id, target_wt_id, target_label.clone())
            .ok_or_else(|| SurfaceError::Platform(format!("turn {turn_id} not found")))?;
        self.status_message = format!("Forked thread at Turn {turn_id} -> {target_label}.");
        Ok(record)
    }

    /// Navigates from a diff hunk's [`ChangeId`] back to its originating `ThreadCard` turn.
    pub fn jump_to_change_provenance(&mut self, change_id: ChangeId) -> Option<u64> {
        let (turn_id, prompt_title) = {
            let prov = self.ag.provenance_for(&change_id)?;
            (prov.turn_id, prov.prompt_title.clone())
        };
        self.ag.selected_turn_id = Some(turn_id);
        self.active_tab = DesktopTab::Editor;
        if !self.shell.is_kiosk_tv() {
            self.set_workspace_mode(WorkspaceMode::ThreadFirst);
        }
        self.status_message = format!("Provenance: Turn {turn_id} · {prompt_title}");
        Some(turn_id)
    }

    /// Pulls fresh state from `srxd` and updates the status footer.
    pub fn refresh_daemon(&mut self) {
        match self.shell.sync_daemon() {
            Ok(state) => {
                if let Some(id) = &self.selected_worktree
                    && !state.worktrees.iter().any(|w| &w.id == id)
                {
                    self.selected_worktree = None;
                }
                if self.selected_worktree.is_none() {
                    self.selected_worktree = state.worktrees.first().map(|w| w.id.clone());
                }
                if let Some(id) = &self.selected_run
                    && !state.runs.iter().any(|r| &r.id == id)
                {
                    self.selected_run = None;
                }
                if self.selected_run.is_none() {
                    self.selected_run = state.runs.first().map(|r| r.id.clone());
                }
                if state.connected {
                    let live_ids: BTreeSet<String> = state
                        .sessions
                        .iter()
                        .map(|s| s.session_id.clone())
                        .collect();
                    if self
                        .selected_session
                        .as_ref()
                        .is_some_and(|id| !live_ids.contains(id))
                    {
                        self.selected_session = None;
                        self.term_selection = None;
                    }
                    self.terminal_emulators
                        .retain(|id, _| live_ids.contains(id));
                    self.session_cursors.retain(|id, _| live_ids.contains(id));
                    self.last_term_dims.retain(|id, _| live_ids.contains(id));
                }
                if self.selected_session.is_none() {
                    self.selected_session = state.sessions.first().map(|s| s.session_id.clone());
                }
                self.ag.threads = state.threads.clone();
                self.ag.thread_checkpoints = state.thread_checkpoints.clone();
                self.ag.thread_queue = state.thread_queue.clone();
                if let Some(id) = &self.ag.active_thread_id
                    && !self.ag.threads.iter().any(|t| &t.id == id)
                {
                    self.ag.active_thread_id = None;
                }
                if self.ag.active_thread_id.is_none() {
                    self.ag.active_thread_id = self.ag.threads.first().map(|t| t.id.clone());
                }
                self.status_message = format!(
                    "Synced: {} worktrees, {} threads, {} sessions, {} approvals, {} open gates.",
                    state.worktrees.len(),
                    state.threads.len(),
                    state.sessions.len(),
                    state.pending_approval_count,
                    state.open_gate_count
                );
                self.observe_quota_rotation();
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let _ = self.dispatch_bg_ipc(move || {
                        let client = DesktopDaemonClient::new(sd);
                        let sessions = client.list_chat_sessions().ok();
                        let pins = client
                            .sync_pins(&srx_proto::PinSyncReq::default())
                            .ok()
                            .map(|p| p.pinned_ids);
                        let comments = client.list_diff_comments(None).ok();
                        let machines = client.list_machines().ok();
                        Box::new(move |view| {
                            if let Some(s) = sessions {
                                view.oc.sessions = s;
                            }
                            if let Some(p) = pins {
                                view.oc.pinned_ids = p;
                            }
                            if let Some(c) = comments {
                                view.oc.diff_comments = c;
                                view.sync_resolved_comments_from_records();
                            }
                            if let Some(m) = machines {
                                view.oc.machines = m;
                            }
                        })
                    });
                }
                if self.inspector_tab == InspectorTab::Plugins {
                    self.sync_marketplace_async();
                }
            }
            Err(err) => {
                self.status_message = format!("Sync failed: {err}");
            }
        }
    }

    fn sync_resolved_comments_from_records(&mut self) {
        self.oc.resolved_comment_ids = self
            .oc
            .diff_comments
            .iter()
            .filter(|c| c.resolved)
            .map(|c| c.annotation_id.clone())
            .collect();
    }

    pub(crate) fn oc_toggle_resolve_comment(&mut self, annotation_id: String) {
        let next = self.oc.toggle_resolve_comment(&annotation_id);
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let aid = annotation_id;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .resolve_diff_comment(&srx_proto::DiffCommentResolveReq {
                        annotation_id: aid.clone(),
                        resolved: next,
                    })
                    .map(|_| client.list_diff_comments(None).ok());
                Box::new(move |view| match result {
                    Ok(comments) => {
                        if let Some(c) = comments {
                            view.oc.diff_comments = c;
                            view.sync_resolved_comments_from_records();
                        }
                        let state = if next { "Resolved" } else { "Reopened" };
                        view.status_message = format!("{state} diff comment {aid}.");
                    }
                    Err(e) => {
                        let _ = view.oc.toggle_resolve_comment(&aid);
                        view.status_message = format!("Resolve comment failed: {e}");
                    }
                })
            });
        }
    }

    pub(crate) fn oc_refresh_all(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let show_archived = self.oc.show_archived;
            let active_sid = self.oc.active_session_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                let pins = client
                    .sync_pins(&srx_proto::PinSyncReq::default())
                    .ok()
                    .map(|p| p.pinned_ids);
                let comments = client.list_diff_comments(None).ok();
                let machines = client.list_machines().ok();
                let auth_accounts = client
                    .auth_provider(&srx_proto::AuthProviderReq {
                        action: "list".to_owned(),
                        provider_id: None,
                        account_label: None,
                        keyring_ref: None,
                    })
                    .ok()
                    .map(|a| a.accounts);
                let settings = client.get_settings().ok();
                let detail = active_sid
                    .as_deref()
                    .and_then(|sid| client.get_chat_session(sid).ok());
                Box::new(move |view| {
                    if let Some(v) = sessions {
                        view.oc.sessions = v;
                    }
                    if let Some(v) = pins {
                        view.oc.pinned_ids = v;
                    }
                    if let Some(v) = comments {
                        view.oc.diff_comments = v;
                        view.sync_resolved_comments_from_records();
                    }
                    if let Some(v) = machines {
                        view.oc.machines = v;
                    }
                    if let Some(v) = auth_accounts {
                        view.oc.auth_accounts = v;
                    }
                    if let Some(s) = settings {
                        view.oc.agent_mode = s.default_agent_mode;
                        view.oc.delivery_mode =
                            if s.default_prompt_delivery.eq_ignore_ascii_case("queue") {
                                srx_proto::InboxDeliveryMode::Queue
                            } else {
                                srx_proto::InboxDeliveryMode::Steer
                            };
                        view.oc.settings.compaction_buffer_pct = s.compaction_buffer_pct;
                        view.oc.settings.theme_slug = s.theme_slug;
                        view.oc.settings.diff_mode = if s.diff_mode.eq_ignore_ascii_case("split") {
                            crate::opencode_desk::DiffViewMode::Split
                        } else {
                            crate::opencode_desk::DiffViewMode::Unified
                        };
                        view.oc.show_thinking = s.show_thinking;
                        view.oc.settings.two_phase_revert = s.two_phase_revert;
                        view.oc.settings.voice_safety_gate = s.voice_safety_gate;
                        view.oc.keymap_mode = match s.keymap_mode.as_str() {
                            "vim" => srx_editor::KeymapMode::Vim,
                            "helix" => srx_editor::KeymapMode::Helix,
                            _ => srx_editor::KeymapMode::Cua,
                        };
                    }
                    if let Some(d) = detail {
                        view.oc.nodes = d.nodes;
                        view.oc.inbox = d.inbox;
                    }
                    view.status_message = format!(
                        "Synced OpenCode state: {} sessions, {} pins, {} comments, {} machines, {} auth refs.",
                        view.oc.sessions.len(),
                        view.oc.pinned_ids.len(),
                        view.oc.diff_comments.len(),
                        view.oc.machines.len(),
                        view.oc.auth_accounts.len()
                    );
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to sync srxd.".to_owned();
    }

    pub(crate) fn oc_create_session(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let agent_mode = self.oc.agent_mode.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .create_chat_session(&srx_proto::ChatSessionCreateReq {
                        agent_mode: Some(agent_mode),
                        ..srx_proto::ChatSessionCreateReq::default()
                    })
                    .map(|created| (created.session_id, client.list_chat_sessions().ok()));
                Box::new(move |view| match result {
                    Ok((sid, sessions)) => {
                        view.oc.active_session_id = Some(sid.clone());
                        view.oc.nodes.clear();
                        view.oc.inbox.clear();
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Created session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Create session failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to create sessions.".to_owned();
    }

    pub(crate) fn oc_select_session(&mut self, session_id: String) {
        self.oc.active_session_id = Some(session_id.clone());
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.get_chat_session(&session_id);
                Box::new(move |view| match result {
                    Ok(detail) => {
                        view.oc.nodes = detail.nodes;
                        view.oc.inbox = detail.inbox;
                        view.status_message = format!("Opened session {session_id}.");
                    }
                    Err(e) => view.status_message = format!("Open session failed: {e}"),
                })
            });
        }
    }

    pub(crate) fn oc_revert(&mut self, phase: srx_proto::RevertPhaseDto) {
        self.oc.revert_staged = matches!(phase, srx_proto::RevertPhaseDto::Stage);
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .revert_chat(&srx_proto::ChatRevertReq {
                        session_id: sid.clone(),
                        phase,
                        target_node_id: None,
                        expected_worktree_digest: None,
                    })
                    .map(|r| {
                        let nodes = client.get_chat_session(&sid).ok().map(|d| d.nodes);
                        (r.phase, r.status, nodes)
                    });
                Box::new(move |view| match result {
                    Ok((phase, status, nodes)) => {
                        if let Some(n) = nodes {
                            view.oc.nodes = n;
                        }
                        view.status_message = format!("Revert {phase} ({status}) complete.");
                    }
                    Err(e) => view.status_message = format!("Revert failed: {e}"),
                })
            });
            return;
        }
        self.status_message = format!("Revert {phase:?} updated locally (offline).");
    }

    pub(crate) fn oc_compact(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let target_ratio_pct = self.oc.settings.compaction_buffer_pct;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .compact_chat(&srx_proto::ChatCompactReq {
                        session_id: sid.clone(),
                        target_ratio_pct: Some(target_ratio_pct),
                    })
                    .map(|r| {
                        let nodes = client.get_chat_session(&sid).ok().map(|d| d.nodes);
                        (r.compacted_nodes, r.saved_tokens, nodes)
                    });
                Box::new(move |view| match result {
                    Ok((compacted_nodes, saved_tokens, nodes)) => {
                        if let Some(n) = nodes {
                            view.oc.nodes = n;
                        }
                        view.status_message = format!(
                            "Compacted {compacted_nodes} node(s), saved {saved_tokens} tokens."
                        );
                    }
                    Err(e) => view.status_message = format!("Compact failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to compact.".to_owned();
    }

    pub(crate) fn oc_sync_pins_replace(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let session_ids = self.oc.pinned_ids.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let resp = client
                    .sync_pins(&srx_proto::PinSyncReq {
                        action: srx_proto::PinSyncAction::Replace,
                        session_ids,
                    })
                    .ok()
                    .map(|r| r.pinned_ids);
                Box::new(move |view| {
                    if let Some(ids) = resp {
                        view.oc.pinned_ids = ids;
                    }
                })
            });
        }
    }

    pub(crate) fn oc_persist_opencode_settings(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let delivery = match self.oc.delivery_mode {
                srx_proto::InboxDeliveryMode::Steer => "steer",
                srx_proto::InboxDeliveryMode::Queue => "queue",
            };
            let diff_mode = match self.oc.settings.diff_mode {
                crate::opencode_desk::DiffViewMode::Unified => "unified",
                crate::opencode_desk::DiffViewMode::Split => "split",
            };
            let keymap_mode = match self.oc.keymap_mode {
                srx_editor::KeymapMode::Vim => "vim",
                srx_editor::KeymapMode::Helix => "helix",
                srx_editor::KeymapMode::Cua => "cua",
            };
            let req = srx_proto::AntigravitySettingsUpdateReq {
                default_agent_mode: Some(self.oc.agent_mode.clone()),
                default_prompt_delivery: Some(delivery.to_owned()),
                compaction_buffer_pct: Some(self.oc.settings.compaction_buffer_pct),
                theme_slug: Some(self.oc.settings.theme_slug.clone()),
                diff_mode: Some(diff_mode.to_owned()),
                show_thinking: Some(self.oc.show_thinking),
                keymap_mode: Some(keymap_mode.to_owned()),
                two_phase_revert: Some(self.oc.settings.two_phase_revert),
                voice_safety_gate: Some(self.oc.settings.voice_safety_gate),
                ..srx_proto::AntigravitySettingsUpdateReq::default()
            };
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let err = client.update_settings(&req).err().map(|e| e.to_string());
                Box::new(move |view| {
                    if let Some(e) = err {
                        view.status_message = format!("OpenCode settings save failed: {e}");
                    }
                })
            });
        }
    }

    pub(crate) fn oc_cycle_agent_mode(&mut self) {
        self.oc.agent_mode = match self.oc.agent_mode.as_str() {
            "Build" => "Plan".to_owned(),
            "Plan" => "General".to_owned(),
            "General" => "Explore".to_owned(),
            _ => "Build".to_owned(),
        };
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let agent_mode = self.oc.agent_mode.clone();
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let sessions = if client
                    .update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: sid,
                        title: None,
                        archived: None,
                        agent_mode: Some(agent_mode),
                    })
                    .is_ok()
                {
                    client.list_chat_sessions_with_archived(show_archived).ok()
                } else {
                    None
                };
                Box::new(move |view| {
                    if let Some(s) = sessions {
                        view.oc.sessions = s;
                    }
                })
            });
        }
        self.status_message = format!("OpenCode agent mode: {}.", self.oc.agent_mode);
    }

    pub(crate) fn oc_rename_session(&mut self, title: String) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id: sid,
                        title: Some(title),
                        archived: None,
                        agent_mode: None,
                    })
                    .map(|updated| {
                        let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                        (updated.session_id, updated.title, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((session_id, title, sessions)) => {
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Renamed {session_id} -> {title}.");
                    }
                    Err(e) => view.status_message = format!("Rename failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to rename.".to_owned();
    }

    #[allow(dead_code)]
    pub(crate) fn oc_unarchive_session(&mut self, session_id: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .update_chat_session(&srx_proto::ChatSessionUpdateReq {
                        session_id,
                        title: None,
                        archived: Some(false),
                        agent_mode: None,
                    })
                    .map(|restored| {
                        let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                        (restored.session_id, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((sid, sessions)) => {
                        view.oc.active_session_id = Some(sid.clone());
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Restored session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Restore failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to restore sessions.".to_owned();
    }

    #[allow(dead_code)]
    pub(crate) fn oc_toggle_show_archived(&mut self) {
        self.oc.show_archived = !self.oc.show_archived;
        self.oc_refresh_all();
    }

    #[allow(dead_code)]
    pub(crate) fn oc_import_session(&mut self, snapshot_json: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let snapshot: srx_proto::ChatSessionExportResp =
                match serde_json::from_str(&snapshot_json) {
                    Ok(v) => v,
                    Err(e) => {
                        self.status_message = format!("Invalid session snapshot JSON: {e}");
                        return;
                    }
                };
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.import_chat_session(&snapshot).map(|imported| {
                    let sid = imported.session_id;
                    let detail = client.get_chat_session(&sid).ok();
                    let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                    (sid, detail, sessions)
                });
                Box::new(move |view| match result {
                    Ok((sid, detail, sessions)) => {
                        view.oc.active_session_id = Some(sid.clone());
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                        }
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Imported session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Import failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to import sessions.".to_owned();
    }

    pub(crate) fn submit_chat_composer_live(&mut self) {
        let raw = self.ag.chat_composer.input.trim().to_owned();
        let local_status = self.ag.submit_chat_composer();
        if self.shell.daemon_state_dir().is_some() && !raw.is_empty() {
            if let Some(t) = raw.strip_prefix("/rename ").map(str::trim)
                && !t.is_empty()
            {
                self.oc_rename_session(t.to_owned());
                return;
            }
            if let Some(q) = raw.strip_prefix("/btw ").map(str::trim)
                && !q.is_empty()
            {
                if self.oc.active_session_id.is_none() {
                    self.oc_create_and_send_prompt(q.to_owned(), true);
                } else {
                    self.oc_send_prompt(q.to_owned(), true);
                }
                return;
            }
            if !raw.starts_with('/') {
                if self.oc.active_session_id.is_none() {
                    self.oc_create_and_send_prompt(raw, false);
                } else {
                    self.oc_send_prompt(raw, false);
                }
                return;
            }
        }
        self.status_message = local_status;
    }

    fn oc_create_and_send_prompt(&mut self, prompt: String, btw: bool) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let delivery = self.oc.delivery_mode;
            let agent_mode = self.oc.agent_mode.clone();
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let created = match client.create_chat_session(&srx_proto::ChatSessionCreateReq {
                    agent_mode: Some(agent_mode.clone()),
                    ..srx_proto::ChatSessionCreateReq::default()
                }) {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = format!("Create session failed: {e}");
                        return Box::new(move |view| {
                            view.status_message = msg;
                        });
                    }
                };
                let sid = created.session_id;
                let prompt_res = client.send_chat_prompt(&srx_proto::ChatPromptReq {
                    session_id: sid.clone(),
                    prompt,
                    delivery,
                    agent_mode,
                    model_id: None,
                    attachments: Vec::new(),
                    btw,
                });
                let result = prompt_res.map(|resp| {
                    let nodes = if btw {
                        None
                    } else {
                        client.get_chat_session(&sid).ok().map(|d| d.nodes)
                    };
                    let sessions = client.list_chat_sessions_with_archived(show_archived).ok();
                    (resp.assistant_text, nodes, sessions)
                });
                Box::new(move |view| {
                    view.oc.active_session_id = Some(sid.clone());
                    view.oc.nodes.clear();
                    view.oc.inbox.clear();
                    match result {
                        Ok((assistant_text, nodes, sessions)) => {
                            if btw {
                                view.oc.btw_answer = Some(assistant_text);
                            } else if let Some(n) = nodes {
                                view.oc.nodes = n;
                            }
                            if let Some(s) = sessions {
                                view.oc.sessions = s;
                            }
                            view.status_message = if btw {
                                "Updated read-only /btw sidecar.".to_owned()
                            } else {
                                format!("Sent prompt to {sid}.")
                            };
                        }
                        Err(e) => view.status_message = format!("Prompt failed: {e}"),
                    }
                })
            });
            return;
        }
        let _ = (prompt, btw);
        self.status_message = "Offline: connect with --state-dir to send prompts.".to_owned();
    }

    pub(crate) fn oc_send_prompt(&mut self, prompt: String, btw: bool) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let delivery = self.oc.delivery_mode;
            let agent_mode = self.oc.agent_mode.clone();
            let show_archived = self.oc.show_archived;
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .send_chat_prompt(&srx_proto::ChatPromptReq {
                        session_id: sid.clone(),
                        prompt,
                        delivery,
                        agent_mode,
                        model_id: None,
                        attachments: Vec::new(),
                        btw,
                    })
                    .map(|resp| {
                        let nodes = if btw {
                            None
                        } else {
                            client.get_chat_session(&sid).ok().map(|d| d.nodes)
                        };
                        let sessions = if btw {
                            None
                        } else {
                            client.list_chat_sessions_with_archived(show_archived).ok()
                        };
                        (resp.assistant_text, nodes, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((assistant_text, nodes, sessions)) => {
                        if btw {
                            view.oc.btw_answer = Some(assistant_text);
                        } else {
                            if let Some(n) = nodes {
                                view.oc.nodes = n;
                            }
                            if let Some(s) = sessions {
                                view.oc.sessions = s;
                            }
                        }
                        view.status_message = if btw {
                            "Updated read-only /btw sidecar.".to_owned()
                        } else {
                            format!("Sent prompt to {sid}.")
                        };
                    }
                    Err(e) => view.status_message = format!("Prompt failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to send prompts.".to_owned();
    }

    pub(crate) fn oc_interrupt(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.interrupt_chat(&sid);
                Box::new(move |view| match result {
                    Ok(()) => view.status_message = format!("Interrupted session {sid}."),
                    Err(e) => view.status_message = format!("Interrupt failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to interrupt.".to_owned();
    }

    pub(crate) fn oc_move_session(&mut self, target_repo_id: String) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .move_chat_session(&srx_proto::ChatSessionMoveReq {
                        session_id: sid.clone(),
                        target_repo_id: target_repo_id.clone(),
                    })
                    .map(|moved| (moved, client.list_chat_sessions().ok()));
                Box::new(move |view| match result {
                    Ok((moved, sessions)) => {
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message =
                            format!("Moved session {sid} to {target_repo_id} (moved={moved}).");
                    }
                    Err(e) => view.status_message = format!("Move session failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to move.".to_owned();
    }

    pub(crate) fn oc_cancel_inbox(&mut self, inbox_id: i64) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .cancel_chat_inbox(&srx_proto::ChatInboxCancelReq {
                        session_id: sid.clone(),
                        inbox_id,
                    })
                    .map(|cancelled| {
                        let detail = client.get_chat_session(&sid).ok();
                        (cancelled, detail)
                    });
                Box::new(move |view| match result {
                    Ok((cancelled, detail)) => {
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                        }
                        view.status_message =
                            format!("Cancelled inbox item {inbox_id} (cancelled={cancelled}).");
                    }
                    Err(e) => view.status_message = format!("Cancel inbox failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to cancel inbox items.".to_owned();
    }

    pub(crate) fn oc_fork_session(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .create_chat_session(&srx_proto::ChatSessionCreateReq {
                        parent_session_id: Some(sid.clone()),
                        ..srx_proto::ChatSessionCreateReq::default()
                    })
                    .map(|forked| {
                        let fid = forked.session_id;
                        let detail = client.get_chat_session(&fid).ok();
                        let sessions = client.list_chat_sessions().ok();
                        (fid, detail, sessions)
                    });
                Box::new(move |view| match result {
                    Ok((fid, detail, sessions)) => {
                        view.oc.active_session_id = Some(fid.clone());
                        if let Some(d) = detail {
                            view.oc.nodes = d.nodes;
                            view.oc.inbox = d.inbox;
                        }
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Forked session {sid} -> {fid}.");
                    }
                    Err(e) => view.status_message = format!("Fork session failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to fork.".to_owned();
    }

    pub(crate) fn oc_add_machine(&mut self, label: String, transport: String, host: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.manage_machine(&srx_proto::MachineManageReq {
                    action: "add".to_owned(),
                    machine_id: None,
                    label: label.clone(),
                    transport,
                    host,
                    user: None,
                });
                Box::new(move |view| match result {
                    Ok(list) => {
                        view.oc.machines = list;
                        view.status_message = format!("Added remote machine {label}.");
                    }
                    Err(e) => view.status_message = format!("Add machine failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to add machines.".to_owned();
    }

    pub(crate) fn oc_register_keychain_ref(
        &mut self,
        provider: String,
        label: String,
        keyring_ref: String,
    ) {
        if !keyring_ref.starts_with("keychain://") {
            self.status_message =
                "Refused: provider credentials must use keychain:// references only.".to_owned();
            return;
        }
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.auth_provider(&srx_proto::AuthProviderReq {
                    action: "login".to_owned(),
                    provider_id: Some(provider.clone()),
                    account_label: Some(label.clone()),
                    keyring_ref: Some(keyring_ref),
                });
                Box::new(move |view| match result {
                    Ok(resp) => {
                        view.oc.auth_accounts = resp.accounts;
                        view.status_message =
                            format!("Registered keychain ref {provider}/{label}.");
                    }
                    Err(e) => view.status_message = format!("Register keychain ref failed: {e}"),
                })
            });
            return;
        }
        self.status_message =
            "Offline: connect with --state-dir to register keychain refs.".to_owned();
    }

    pub(crate) fn oc_switch_auth(&mut self, provider: String, label: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.auth_provider(&srx_proto::AuthProviderReq {
                    action: "switch".to_owned(),
                    provider_id: Some(provider.clone()),
                    account_label: Some(label.clone()),
                    keyring_ref: None,
                });
                Box::new(move |view| match result {
                    Ok(resp) => {
                        view.oc.auth_accounts = resp.accounts;
                        view.status_message = format!("Switched keychain ref {provider}/{label}.");
                    }
                    Err(e) => view.status_message = format!("Switch keychain ref failed: {e}"),
                })
            });
            return;
        }
        self.status_message =
            "Offline: connect with --state-dir to switch keychain refs.".to_owned();
    }

    pub(crate) fn oc_logout_auth(&mut self, provider: String, label: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.auth_provider(&srx_proto::AuthProviderReq {
                    action: "logout".to_owned(),
                    provider_id: Some(provider.clone()),
                    account_label: Some(label.clone()),
                    keyring_ref: None,
                });
                Box::new(move |view| match result {
                    Ok(resp) => {
                        view.oc.auth_accounts = resp.accounts;
                        view.status_message =
                            format!("Logged out keychain ref {provider}/{label}.");
                    }
                    Err(e) => view.status_message = format!("Logout keychain ref failed: {e}"),
                })
            });
            return;
        }
        self.status_message =
            "Offline: connect with --state-dir to logout keychain refs.".to_owned();
    }

    pub(crate) fn oc_export_session(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.export_chat_session(&sid);
                Box::new(move |view| match result {
                    Ok(exp) => {
                        if let Ok(json) = serde_json::to_string_pretty(&exp) {
                            view.oc.last_export_json = Some(json);
                        }
                        view.status_message = format!(
                            "Exported sanitized {sid} ({} nodes, sha256={}).",
                            exp.nodes.len(),
                            exp.sha256_hex
                        );
                    }
                    Err(e) => view.status_message = format!("Export failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to export.".to_owned();
    }

    pub(crate) fn oc_archive_session(&mut self) {
        #[cfg(unix)]
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.clone(),
        ) {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .delete_chat_session(&sid)
                    .map(|()| client.list_chat_sessions().ok());
                Box::new(move |view| match result {
                    Ok(sessions) => {
                        view.oc.active_session_id = None;
                        view.oc.nodes.clear();
                        view.oc.inbox.clear();
                        if let Some(s) = sessions {
                            view.oc.sessions = s;
                        }
                        view.status_message = format!("Archived session {sid}.");
                    }
                    Err(e) => view.status_message = format!("Archive failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: select a live session to archive.".to_owned();
    }

    pub(crate) fn oc_create_pair_qr(&mut self) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.create_pair_ticket("ios", 120);
                Box::new(move |view| match result {
                    Ok(pair) => {
                        let uri = format!("sharbh://pair?code={}", pair.ticket_code);
                        view.oc.last_pair_qr_uri = Some(uri.clone());
                        view.select_tab(DesktopTab::Pairing);
                        view.status_message = format!("Created mobile pairing QR: {uri}");
                    }
                    Err(e) => view.status_message = format!("Pair QR failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to generate Pair QR.".to_owned();
    }

    pub(crate) fn oc_voice_check(&mut self, transcript: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let session_id = self.oc.active_session_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.voice_session(&srx_proto::VoiceSessionReq {
                    session_id,
                    action: "dictate".to_owned(),
                    transcript_utf8: Some(transcript),
                    audio_digest_hex: None,
                    confidence_bps: 9_500,
                });
                Box::new(move |view| match result {
                    Ok(v) => {
                        view.status_message = if let Some(reason) = v.blocked_reason {
                            format!("Voice BLOCKED: {reason}")
                        } else if v.requires_confirmation {
                            format!("Voice CONFIRM: {}", v.sanitized_transcript)
                        } else {
                            format!("Voice {}: {}", v.status, v.sanitized_transcript)
                        };
                    }
                    Err(e) => view.status_message = format!("Voice check failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir for voice check.".to_owned();
    }

    pub(crate) fn oc_add_diff_comment(&mut self, file: String, body: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client
                    .add_diff_comment(&srx_proto::DiffCommentAddReq {
                        worktree_id: None,
                        file_path: file,
                        content_hash: "0".repeat(64),
                        line_start: 1,
                        line_end: 1,
                        author: "desktop-reviewer".to_owned(),
                        body,
                        session_id: None,
                    })
                    .map(|c| (c.annotation_id, client.list_diff_comments(None).ok()));
                Box::new(move |view| match result {
                    Ok((annotation_id, comments)) => {
                        if let Some(c) = comments {
                            view.oc.diff_comments = c;
                            view.sync_resolved_comments_from_records();
                        }
                        view.status_message = format!("Added diff comment {annotation_id}.");
                    }
                    Err(e) => view.status_message = format!("Add diff comment failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to comment.".to_owned();
    }

    pub(crate) fn oc_remove_machine(&mut self, label: String, transport: String, host: String) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(sd);
                let result = client.manage_machine(&srx_proto::MachineManageReq {
                    action: "remove".to_owned(),
                    machine_id: None,
                    label: label.clone(),
                    transport,
                    host,
                    user: None,
                });
                Box::new(move |view| match result {
                    Ok(machines) => {
                        view.oc.machines = machines;
                        view.status_message = format!("Removed machine {label}.");
                    }
                    Err(e) => view.status_message = format!("Remove machine failed: {e}"),
                })
            });
            return;
        }
        self.status_message = "Offline: connect with --state-dir to manage machines.".to_owned();
    }

    fn sync_marketplace_async(&mut self) {
        #[cfg(unix)]
        {
            let Some(sd) = self.shell.daemon_state_dir() else {
                self.status_message =
                    "Marketplace: Marketplace browse requires live srxd (--state-dir) or srx hub search."
                        .to_owned();
                return;
            };
            let req = self.shell.subsystems().marketplace.build_search_request();
            let _ = self.dispatch_bg_ipc(move || {
                let bridge = crate::UiDaemonBridge::new(sd);
                let shards = if req.tap.is_none() {
                    match bridge.list_marketplace_shards() {
                        Ok(s) => Some(s),
                        Err(e) => {
                            let msg = format!("Marketplace: {e}");
                            return Box::new(move |view| {
                                view.status_message = msg;
                            });
                        }
                    }
                } else {
                    None
                };
                let resp = bridge.search_marketplace(&req).map_err(|e| format!("{e}"));
                Box::new(move |view| {
                    if let Some(s) = shards {
                        view.shell.subsystems_mut().marketplace.apply_shard_list(&s);
                    }
                    match resp {
                        Ok(r) => {
                            let tap = r.tap.clone();
                            let count = r.rows.len();
                            let ver = r.snapshot_version;
                            let epoch = r.revocation_epoch;
                            view.shell
                                .subsystems_mut()
                                .marketplace
                                .apply_search_response(&r);
                            view.status_message = format!(
                                "Marketplace [{tap}] synced: {count} rows (v{ver}, rev {epoch})."
                            );
                        }
                        Err(err) => {
                            view.status_message = format!("Marketplace: {err}");
                        }
                    }
                })
            });
        }
        #[cfg(not(unix))]
        {
            self.status_message =
                "Marketplace: Marketplace Unix IPC unavailable on this target.".to_owned();
        }
    }

    /// Refreshes verified Hub marketplace shards and search rows from `srxd`.
    pub fn refresh_marketplace(&mut self) {
        self.sync_marketplace_async();
    }

    /// Switches the active worktree selection and clears stale diff state.
    pub fn select_worktree(&mut self, worktree_id: String) {
        self.selected_worktree = Some(worktree_id.clone());
        self.shell.diff_review.hunks.clear();
        self.hunk_headers.clear();
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.status_message = format!("Selected worktree {worktree_id}.");
        if self.active_tab == DesktopTab::Diff && self.shell.daemon_state_dir().is_some() {
            let _ = self.load_selected_worktree_diff();
        }
    }

    /// Updates a worktree Kanban card state via `srxd` (blocked in TV kiosk mode).
    pub fn update_worktree_card_state(
        &mut self,
        worktree_id: String,
        card_state: WorktreeCardState,
    ) -> Result<(), SurfaceError> {
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::UpdateWorktreeCard(
                WorktreeCardUpdateReq {
                    id: worktree_id.clone(),
                    card_state,
                },
            ))?;
        self.status_message = format!("Worktree {worktree_id} moved to {}.", card_state.as_str());
        self.refresh_daemon();
        Ok(())
    }

    /// Removes the selected worktree via `srxd` (blocked in TV kiosk mode).
    pub fn remove_selected_worktree(&mut self, force: bool) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(id) = self.selected_worktree.clone() else {
            self.status_message = "Select a worktree first.".to_owned();
            return Ok(());
        };
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::RemoveWorktree(WorktreeRemoveReq {
                id: id.clone(),
                force,
            }))?;
        self.selected_worktree = None;
        self.shell.diff_review.hunks.clear();
        self.hunk_headers.clear();
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.status_message = format!("Removed worktree {id}.");
        self.refresh_daemon();
        Ok(())
    }

    /// Selects an active or stopped orchestration run in the sidebar.
    pub fn select_run(&mut self, run_id: String) {
        self.selected_run = Some(run_id.clone());
        self.status_message = format!("Selected run {run_id}.");
    }

    /// Starts a new orchestration run via `srxd` (blocked in TV kiosk mode).
    pub fn start_run(&mut self, name: Option<String>) -> Result<RunRecord, SurfaceError> {
        let run_name = name.unwrap_or_else(|| format!("run-{}", self.run_counter));
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateRun(RunCreateReq {
                name: run_name,
                worktree_id: self.selected_worktree.clone(),
                max_depth: Some(4),
            }))?;
        self.run_counter = self.run_counter.saturating_add(1);
        let DesktopLiveResult::Run(record) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for CreateRun".to_owned(),
            ));
        };
        self.selected_run = Some(record.id.clone());
        self.status_message = format!("Started run {}.", record.name);
        self.refresh_daemon();
        Ok(record)
    }

    /// Stops one orchestration run via `srxd` (blocked in TV kiosk mode).
    pub fn stop_run(&mut self, run_id: String) -> Result<RunRecord, SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::UpdateRun(RunUpdateReq {
                run_id,
                status: "stopped".to_owned(),
            }))?;
        let DesktopLiveResult::Run(record) = result else {
            return Err(SurfaceError::Platform(
                "unexpected srxd response for UpdateRun".to_owned(),
            ));
        };
        self.status_message = format!("Stopped run {}.", record.name);
        self.refresh_daemon();
        Ok(record)
    }

    /// Stops the currently selected orchestration run (blocked in TV kiosk mode).
    pub fn stop_selected_run(&mut self) -> Result<Option<RunRecord>, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(run_id) = self.selected_run.clone() else {
            self.status_message = "Select a run first.".to_owned();
            return Ok(None);
        };
        Ok(Some(self.stop_run(run_id)?))
    }

    /// Creates a quick worktree via `srxd` (blocked in TV kiosk mode).
    pub fn create_quick_worktree(&mut self) -> Result<(), SurfaceError> {
        let slug = format!("wt-{}", self.worktree_counter);
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreateWorktree(WorktreeCreateReq {
                slug: slug.clone(),
                branch: Some(format!("task/{slug}")),
                base_ref: None,
                cow_seed: false,
            }))?;
        self.worktree_counter = self.worktree_counter.saturating_add(1);
        if let DesktopLiveResult::Worktree(record) = result {
            self.selected_worktree = Some(record.id);
            self.status_message = format!("Created worktree {}.", record.slug);
        }
        self.refresh_daemon();
        Ok(())
    }

    /// Spawns a shell PTY session via `srxd` (blocked in TV kiosk mode).
    pub fn spawn_shell_session(&mut self) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::SpawnSession(SessionSpawnReq {
                worktree_id: self.selected_worktree.clone(),
                cwd: None,
                program: None,
                args: Vec::new(),
                cols: Some(DEFAULT_TERM_COLS as u16),
                rows: Some(DEFAULT_TERM_ROWS as u16),
            }))?;
        if let DesktopLiveResult::Session(info) = result {
            self.selected_session = Some(info.session_id.clone());
            self.status_message = format!("Spawned session {}.", info.session_id);
        }
        self.refresh_daemon();
        Ok(())
    }

    /// Reads incremental output from the selected PTY session starting at its saved cursor.
    pub fn poll_selected_session_incremental(&mut self) -> Result<bool, SurfaceError> {
        let Some(session_id) = self.selected_session.clone() else {
            return Ok(false);
        };
        let after_seq = *self.session_cursors.get(&session_id).unwrap_or(&0);
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ReadSession(SessionReadReq {
                session_id: session_id.clone(),
                after_seq,
                max_bytes: Some(16_384),
            }))?;
        let DesktopLiveResult::SessionOutput(resp) = result else {
            return Ok(false);
        };
        self.session_cursors
            .insert(session_id.clone(), resp.next_seq);
        let mut changed = false;
        if !resp.data_utf8.is_empty() {
            self.terminal_emulators
                .entry(session_id.clone())
                .or_insert_with(|| TerminalScreen::new(DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS))
                .feed(&resp.data_utf8);
            self.stream_poll_count = self.stream_poll_count.saturating_add(1);
            changed = true;
        }
        if resp.next_seq != after_seq || !resp.alive {
            let state = if resp.alive { "alive" } else { "exited" };
            self.status_message = format!("Session {session_id}: seq={} ({state}).", resp.next_seq);
            changed = true;
        }
        Ok(changed)
    }

    /// Reads incremental output from the selected PTY session.
    pub fn read_selected_session(&mut self) -> Result<(), SurfaceError> {
        if self.selected_session.is_none() {
            self.status_message = "Select a session first.".to_owned();
            return Ok(());
        }
        let changed = self.poll_selected_session_incremental()?;
        if !changed && let Some(sid) = &self.selected_session {
            let seq = *self.session_cursors.get(sid).unwrap_or(&0);
            self.status_message = format!("No new output past seq {seq}.");
        }
        Ok(())
    }

    /// Sends UTF-8 input to the selected PTY session (blocked in TV kiosk mode).
    pub fn send_session_input(&mut self, data_utf8: String) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(session_id) = self.selected_session.clone() else {
            self.status_message = "Select a session first.".to_owned();
            return Ok(());
        };
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::WriteSession(SessionWriteReq {
                session_id,
                data_utf8,
            }))?;
        let _ = self.poll_selected_session_incremental();
        self.mark_region_dirty(PartRegion::TerminalDock);
        Ok(())
    }

    /// Terminates the selected PTY session (blocked in TV kiosk mode).
    pub fn kill_selected_session(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(session_id) = self.selected_session.clone() else {
            self.status_message = "Select a session first.".to_owned();
            return Ok(());
        };
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::KillSession(SessionKillReq {
                session_id: session_id.clone(),
            }))?;
        self.terminal_emulators.remove(&session_id);
        self.session_cursors.remove(&session_id);
        self.last_term_dims.remove(&session_id);
        if self.selected_session.as_deref() == Some(session_id.as_str()) {
            self.selected_session = None;
            self.term_selection = None;
        }
        self.status_message = format!("Killed session {session_id}.");
        self.refresh_daemon();
        Ok(())
    }

    /// Returns a plain-text snapshot of the active PTY session directly from [`TerminalScreen`].
    #[must_use]
    pub fn active_session_text(&self) -> String {
        self.selected_session
            .as_deref()
            .and_then(|sid| self.terminal_emulators.get(sid))
            .map(TerminalScreen::plain_text_snapshot)
            .unwrap_or_default()
    }

    /// Evicts emulator, cursor, and dimension state for sessions absent from `live_ids`.
    pub fn evict_removed_sessions(&mut self, live_ids: &BTreeSet<String>) {
        if self
            .selected_session
            .as_ref()
            .is_some_and(|id| !live_ids.contains(id))
        {
            self.selected_session = None;
            self.term_selection = None;
        }
        self.terminal_emulators
            .retain(|id, _| live_ids.contains(id));
        self.session_cursors.retain(|id, _| live_ids.contains(id));
        self.last_term_dims.retain(|id, _| live_ids.contains(id));
    }

    /// Clears the visible scrollback buffer without rewinding the incremental sequence cursor.
    pub fn clear_selected_session_output(&mut self) {
        if let Some(sid) = &self.selected_session
            && let Some(term) = self.terminal_emulators.get_mut(sid)
        {
            term.clear();
        }
        self.status_message = "Cleared terminal output.".to_owned();
    }

    /// Toggles automatic background PTY streaming on or off.
    pub fn toggle_streaming(&mut self) -> bool {
        self.streaming_enabled = !self.streaming_enabled;
        self.status_message = if self.streaming_enabled {
            "Streaming enabled.".to_owned()
        } else {
            "Streaming paused.".to_owned()
        };
        self.streaming_enabled
    }

    /// Returns the active polling interval in milliseconds derived from [`AdaptiveFramePacer`].
    pub fn stream_interval_ms(&self) -> Option<u64> {
        match self.active_pacing_tier() {
            PacingTier::Dormant0Hz => None,
            PacingTier::TvWallboard2Hz => Some(crate::gpui::kiosk::TV_KIOSK_POLL_MS),
            PacingTier::InteractiveNative { .. } => Some(50),
            PacingTier::BackgroundStream15Hz => Some(500),
        }
    }

    /// Keeps the initial desktop window minimal-by-default (`Chat`, collapsed drawers, `F2 Flat`).
    pub fn bootstrap_interactive_window(&mut self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        self.terminal_drawer_open = false;
        self.sidebar_collapsed = true;
        self.inspector_open = false;
        self.center_split = CenterSplitMode::CodeOnly;
        self.active_tab = DesktopTab::Chat;
        self.active_input = InputTarget::ChatComposer;
        self.status_message = "Ready. Use / for commands or @ for context.".to_owned();
    }

    /// Selects a session and focuses the live terminal pane (read-only on TV kiosks).
    pub fn select_session_and_focus(&mut self, sid: String) {
        self.selected_session = Some(sid);
        self.term_selection = None;
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::TerminalLive;
        }
    }

    /// Spawns a new interactive shell session, reveals the terminal split, and focuses it.
    pub fn new_terminal_and_focus(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks terminal spawn.".to_owned();
            return;
        }
        if self.center_split == CenterSplitMode::CodeOnly {
            self.center_split = CenterSplitMode::SideBySide;
        }
        self.terminal_drawer_open = true;
        let res = self.spawn_shell_session();
        self.apply_action_status(res);
        if self.selected_session.is_some() {
            self.active_input = InputTarget::TerminalLive;
        }
    }

    /// Closes one open editor tab and selects the adjacent tab when present.
    pub fn close_editor_tab(&mut self, rel_path: &str) {
        if let Some(pos) = self.open_tabs.iter().position(|p| p == rel_path) {
            self.open_tabs.remove(pos);
            let was_active = self
                .workspace
                .active_doc
                .as_ref()
                .is_some_and(|d| d.rel_path == rel_path);
            if was_active {
                if let Some(next) = self
                    .open_tabs
                    .get(pos.min(self.open_tabs.len().saturating_sub(1)))
                    .cloned()
                {
                    let _ = self.open_workspace_file(&next);
                } else {
                    self.workspace.active_doc = None;
                }
            }
        }
    }

    /// Captures the current workbench geometry into [`WorkbenchLayoutV1`].
    #[must_use]
    pub fn workbench_layout_snapshot(&self) -> WorkbenchLayoutV1 {
        let inspector_tab = match self.inspector_tab {
            InspectorTab::Approvals => "approvals",
            InspectorTab::Diff => "diff",
            InspectorTab::Plan => "plan",
            InspectorTab::Agents => "agents",
            InspectorTab::Debug => "debug",
            InspectorTab::Tests => "tests",
            InspectorTab::Notebooks => "notebooks",
            InspectorTab::Plugins => "plugins",
            InspectorTab::BlockStack => "block_stack",
        };
        let center_split = match self.center_split {
            CenterSplitMode::SideBySide => "side_by_side",
            CenterSplitMode::Stacked => "stacked",
            CenterSplitMode::TerminalOnly => "terminal_only",
            CenterSplitMode::CodeOnly => "code_only",
        };
        let bottom_drawer_tab = match self.bottom_drawer_tab {
            BottomDrawerTab::Terminal => "terminal",
            BottomDrawerTab::Problems => "problems",
            BottomDrawerTab::Output => "output",
            BottomDrawerTab::DebugConsole => "debug_console",
            BottomDrawerTab::Tasks => "tasks",
            BottomDrawerTab::Processes => "processes",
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

    /// Applies a [`DesktopLiveState`] snapshot to selections, emulators, and thread lists.
    pub fn apply_daemon_snapshot(&mut self, state: DesktopLiveState) {
        let is_kiosk = self.shell.is_kiosk_tv();
        let connected = state.connected;
        let wt_count = state.worktrees.len();
        let th_count = state.threads.len();
        let sess_count = state.sessions.len();
        let approval_count = state.pending_approval_count;
        let gate_count = state.open_gate_count;

        let live_worktrees: BTreeSet<String> =
            state.worktrees.iter().map(|w| w.id.clone()).collect();
        let live_runs: BTreeSet<String> = state.runs.iter().map(|r| r.id.clone()).collect();
        let live_sessions: BTreeSet<String> = state
            .sessions
            .iter()
            .map(|s| s.session_id.clone())
            .collect();
        let first_wt = state.worktrees.first().map(|w| w.id.clone());
        let first_run = state.runs.first().map(|r| r.id.clone());
        let first_sess = state.sessions.first().map(|s| s.session_id.clone());

        self.ag.threads = state.threads.clone();
        self.ag.thread_checkpoints = state.thread_checkpoints.clone();
        self.ag.thread_queue = state.thread_queue.clone();
        if let Some(id) = &self.ag.active_thread_id
            && !self.ag.threads.iter().any(|t| &t.id == id)
        {
            self.ag.active_thread_id = None;
        }
        if self.ag.active_thread_id.is_none() {
            self.ag.active_thread_id = self.ag.threads.first().map(|t| t.id.clone());
        }

        let _ = self.shell.apply_live_state_snapshot(state);
        self.observe_quota_rotation();
        if is_kiosk {
            self.tv_disconnected_secs = 0;
        }
        if let Some(id) = &self.selected_worktree
            && !live_worktrees.contains(id)
        {
            self.selected_worktree = None;
        }
        if self.selected_worktree.is_none() {
            self.selected_worktree = first_wt;
        }
        if let Some(id) = &self.selected_run
            && !live_runs.contains(id)
        {
            self.selected_run = None;
        }
        if self.selected_run.is_none() {
            self.selected_run = first_run;
        }
        if connected {
            self.evict_removed_sessions(&live_sessions);
        }
        if self.selected_session.is_none() {
            self.selected_session = first_sess;
        }
        self.status_message = format!(
            "Synced: {wt_count} worktrees, {th_count} threads, {sess_count} sessions, {approval_count} approvals, {gate_count} open gates."
        );
        self.mark_region_dirty(PartRegion::TopBar);
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::StatusBar);
    }

    /// Decodes a local PNG/JPEG/WebP raster off the UI thread into the shared `<= 32 MiB` LRU cache.
    pub fn decode_preview_raster_async(
        &mut self,
        cache_key: String,
        raw_bytes: Vec<u8>,
        cx: &mut Context<'_, Self>,
    ) {
        if self.raster_cache.get(&cache_key).is_some() {
            return;
        }
        self.raster_decode_task = Some(cx.spawn(
            async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
                let decoded = cx
                    .background_executor()
                    .spawn(async move { crate::media::decode_local_raster_bounded(&raw_bytes) })
                    .await;
                let _ = this.update(cx, |view, cx| {
                    match decoded {
                        Ok(img) => {
                            let _ = view.raster_cache.insert(cache_key, img);
                            view.mark_region_dirty(PartRegion::MainStage);
                        }
                        Err(err) => {
                            view.status_message = format!("Raster decode blocked: {err}");
                        }
                    }
                    cx.notify();
                });
            },
        ));
    }

    /// Evicts a single decoded local raster preview on close.
    pub fn evict_preview_raster(&mut self, cache_key: &str) -> bool {
        self.raster_cache.evict(cache_key)
    }

    /// Drops all cached decoded local rasters.
    pub fn clear_preview_rasters(&mut self) {
        self.raster_cache.clear();
    }

    /// Starts the persistent 3-lane [`crate::daemon::DaemonWorker`] and async wakeup drain task.
    pub fn start_daemon_worker(&mut self, cx: &mut Context<'_, Self>) {
        if self.daemon_worker.is_some() {
            return;
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let wakeup = std::sync::Arc::clone(&self.daemon_wakeup);
        let notify_cb: crate::daemon::WorkerWakeupFn = std::sync::Arc::new(move || {
            wakeup.notify();
        });
        let worker = DesktopDaemonClient::new(dir).spawn_worker_with_wakeup(Some(notify_cb));
        self.daemon_worker = Some(worker);
        let drain_wakeup = std::sync::Arc::clone(&self.daemon_wakeup);
        self.daemon_worker_drain_task = Some(cx.spawn(
            async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
                loop {
                    drain_wakeup.wait().await;
                    let Ok(keep_going) = this.update(cx, |view, cx| {
                        if view.daemon_worker.is_none() && !view.bg_ipc.is_running() {
                            return false;
                        }
                        if view.drain_daemon_worker_responses() > 0 {
                            cx.notify();
                        }
                        true
                    }) else {
                        break;
                    };
                    if !keep_going {
                        break;
                    }
                }
            },
        ));
    }

    /// Dispatches a blocking daemon RPC onto the bounded background IPC worker thread.
    pub(crate) fn dispatch_bg_ipc<F>(&self, work: F) -> bool
    where
        F: FnOnce() -> BgIpcApplyFn + Send + 'static,
    {
        self.bg_ipc.submit(Box::new(work))
    }

    /// Drains completed background IPC apply callbacks without blocking.
    pub(crate) fn drain_bg_ipc_callbacks(&mut self) -> usize {
        let pending = self.bg_ipc.take_pending();
        let count = pending.len();
        for apply in pending {
            apply(self);
        }
        count
    }

    /// Queues one action onto the persistent 3-lane [`crate::daemon::DaemonWorker`].
    pub fn submit_daemon_action(
        &mut self,
        action: DesktopLiveAction,
        session_id: Option<String>,
        is_global_control: bool,
    ) -> Result<u64, SurfaceError> {
        let Some(worker) = self.daemon_worker.as_ref() else {
            return Err(SurfaceError::Platform(
                "daemon worker not running".to_owned(),
            ));
        };
        self.daemon_req_seq = self.daemon_req_seq.wrapping_add(1);
        let req_id = self.daemon_req_seq;
        let meta = WorkerRequestMeta {
            req_id,
            worktree_id: self.selected_worktree.clone(),
            session_id,
            view_epoch: None,
            stream_seq: 0,
            is_global_control,
        };
        worker.submit_with_meta(meta, action)?;
        Ok(req_id)
    }

    /// Drains completed envelopes from [`crate::daemon::DaemonWorker`] and background IPC callbacks without blocking.
    pub fn drain_daemon_worker_responses(&mut self) -> usize {
        let mut count = self.drain_bg_ipc_callbacks();
        let Some(worker) = self.daemon_worker.as_ref() else {
            return count;
        };
        let mut drained = Vec::new();
        while let Some(env) = worker.try_recv_envelope() {
            drained.push(env);
        }
        let metrics = worker.metrics();
        self.shell.record_ipc_metrics(&metrics);
        count += drained.len();
        for env in drained {
            match env.result {
                Ok(DesktopLiveResult::Snapshot(snapshot)) => {
                    self.apply_daemon_snapshot(*snapshot);
                }
                Ok(DesktopLiveResult::SessionOutput(resp)) => {
                    if let Some(sid) = env.meta.session_id {
                        let after_seq = *self.session_cursors.get(&sid).unwrap_or(&0);
                        self.session_cursors.insert(sid.clone(), resp.next_seq);
                        if !resp.data_utf8.is_empty() {
                            self.terminal_emulators
                                .entry(sid)
                                .or_insert_with(|| {
                                    TerminalScreen::new(DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS)
                                })
                                .feed(&resp.data_utf8);
                            self.stream_poll_count = self.stream_poll_count.saturating_add(1);
                            self.mark_region_dirty(PartRegion::TerminalDock);
                        } else if resp.next_seq != after_seq || !resp.alive {
                            self.mark_region_dirty(PartRegion::TerminalDock);
                        }
                    }
                }
                Ok(DesktopLiveResult::SwarmEvents(events)) => {
                    if !events.is_empty() && self.apply_polled_swarm_events(events) > 0 {
                        self.mark_region_dirty(PartRegion::StatusBar);
                    }
                }
                Err(_) if self.shell.is_kiosk_tv() => {
                    self.tv_disconnected_secs = self.tv_disconnected_secs.saturating_add(1);
                    self.mark_region_dirty(PartRegion::StatusBar);
                }
                _ => {}
            }
        }
        count
    }

    /// Builds a validated [`WorkbenchLayoutV2`] snapshot scoped to `repo_root_hash`.
    pub fn workbench_layout_v2_snapshot(&self) -> WorkbenchLayoutV2 {
        let workspace_mode = match self.shell.layout.mode {
            WorkspaceMode::IdeFull => "ide_full",
            WorkspaceMode::ThreadFirst => "thread_first",
        };
        let active_drawer_tool = match self.inspector_tab {
            InspectorTab::Plugins => "plugins",
            InspectorTab::Agents => "background_tasks",
            InspectorTab::BlockStack => "block_stack",
            _ => "review",
        };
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

    /// Persists sidecar `quota-panel.v1.json` atomically without touching `WorkbenchLayoutV1`.
    pub fn persist_quota_panel(&self) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let _ = save_quota_panel_file(&dir.join(QUOTA_PANEL_FILENAME), &self.quota_panel);
    }

    pub(crate) fn begin_resize(
        &mut self,
        handle: crate::gpui::splits::ResizeHandle,
        pos: gpui::Point<Pixels>,
    ) {
        use crate::gpui::splits::ResizeHandle;
        self.active_resize = Some(handle);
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
                if self.center_split == CenterSplitMode::Stacked {
                    self.resize_origin_px = f32::from(pos.y);
                } else {
                    self.resize_origin_px = f32::from(pos.x);
                }
                self.resize_start_val = self.split_ratio;
            }
        }
    }

    pub(crate) fn update_resize(&mut self, pos: gpui::Point<Pixels>) -> bool {
        use crate::gpui::splits::ResizeHandle;
        let Some(handle) = self.active_resize else {
            return false;
        };
        match handle {
            ResizeHandle::Rail => {
                let dx = f32::from(pos.x) - self.resize_origin_px;
                self.rail_width_px =
                    (self.resize_start_val + dx).clamp(MIN_RAIL_WIDTH_PX, MAX_RAIL_WIDTH_PX);
            }
            ResizeHandle::Inspector => {
                let dx = self.resize_origin_px - f32::from(pos.x);
                self.inspector_width_px = (self.resize_start_val + dx)
                    .clamp(MIN_INSPECTOR_WIDTH_PX, MAX_INSPECTOR_WIDTH_PX);
            }
            ResizeHandle::CenterSplit => {
                let (delta, span) = if self.center_split == CenterSplitMode::Stacked {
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
        }
        true
    }

    pub(crate) fn finish_resize(&mut self) -> bool {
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
        }
        self.active_resize = None;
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

    /// Cycles the center stage split mode (`SideBySide -> Stacked -> TerminalOnly -> CodeOnly`).
    pub fn cycle_center_split(&mut self) -> CenterSplitMode {
        self.center_split = match self.center_split {
            CenterSplitMode::SideBySide => CenterSplitMode::Stacked,
            CenterSplitMode::Stacked => CenterSplitMode::TerminalOnly,
            CenterSplitMode::TerminalOnly => CenterSplitMode::CodeOnly,
            CenterSplitMode::CodeOnly => CenterSplitMode::SideBySide,
        };
        self.terminal_drawer_open = self.center_split != CenterSplitMode::CodeOnly;
        self.persist_workbench_layout();
        self.center_split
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
        if !self.inspector_open {
            return None;
        }
        Some(match self.inspector_tab {
            InspectorTab::Plugins => srx_kit::ToolId::Plugins,
            InspectorTab::Agents => srx_kit::ToolId::BackgroundTasks,
            _ => srx_kit::ToolId::Review,
        })
    }

    /// Computes passive Wave 3 attention counters (`0 Hz` when dormant).
    #[must_use]
    pub fn tool_badge_counts(&self) -> srx_kit::ToolBadgeCounts {
        let live = self.shell.live_state();
        let (active_tasks, failed_tasks) = match self.last_bg_tasks.as_ref() {
            Some(bg) => (bg.active_count, bg.failed_count),
            None => {
                let active = live.runs.iter().filter(|r| r.status == "active").count();
                let failed = live.runs.iter().filter(|r| r.status == "failed").count();
                (
                    u16::try_from(active).unwrap_or(u16::MAX),
                    u16::try_from(failed).unwrap_or(u16::MAX),
                )
            }
        };
        let unread_review_hunks =
            u16::try_from(self.shell.diff_review.hunks.len()).unwrap_or(u16::MAX);
        let failed_terminals = u16::try_from(
            live.sessions
                .iter()
                .filter(|s| s.exit_code.is_some_and(|c| c != 0))
                .count(),
        )
        .unwrap_or(u16::MAX);
        let pending_approvals = u16::try_from(
            live.pending_approval_count
                .saturating_add(live.open_gate_count),
        )
        .unwrap_or(u16::MAX);
        srx_kit::ToolBadgeCounts {
            active_tasks,
            failed_tasks,
            unread_review_hunks,
            failed_terminals,
            pending_approvals,
        }
    }

    /// Refreshes the unified background-tasks rollup over `CMD_BG_TASKS_SUMMARY` (`0x00CB`).
    pub fn refresh_bg_tasks_summary(
        &mut self,
        include_completed: bool,
    ) -> Result<srx_proto::BgTasksSummaryResp, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "daemon state_dir not attached".to_owned(),
            ));
        };
        let resp = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).bg_tasks_summary(
            &srx_proto::BgTasksSummaryReq {
                include_completed,
                limit: 64,
            },
        )?;
        self.status_message = format!(
            "Tasks: {} active, {} failed.",
            resp.active_count, resp.failed_count
        );
        self.last_bg_tasks = Some(resp.clone());
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.mark_region_dirty(PartRegion::TopBar);
        Ok(resp)
    }

    /// Probes lazy `srx-webview` health posture via `CMD_WEBVIEW_HEALTH` (`0x00CC`).
    pub fn probe_webview_health(&mut self) -> Result<srx_proto::WebviewHealthResp, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "daemon state_dir not attached".to_owned(),
            ));
        };
        let health = self
            .shell
            .subsystems_mut()
            .webview_bridge
            .probe_daemon_health(&dir)?;
        self.status_message = format!(
            "WebView health: {:?} (available_in_build={}).",
            health.state, health.available_in_build
        );
        self.last_webview_health = Some(health.clone());
        Ok(health)
    }

    /// Queries bounded media metadata and handoff posture via `CMD_MEDIA_STAT_RANGE` (`0x00CA`).
    pub fn stat_workspace_media(
        &mut self,
        worktree_id: impl Into<String>,
        rel_path: impl Into<String>,
    ) -> Result<srx_proto::MediaStatRangeResp, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "daemon state_dir not attached".to_owned(),
            ));
        };
        let resp = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).media_stat_range(
            &srx_proto::MediaStatRangeReq {
                worktree_id: worktree_id.into(),
                rel_path: rel_path.into(),
            },
        )?;
        self.status_message = if resp.os_handoff_required {
            format!("Media '{}' requires OS Open in Viewer.", resp.rel_path)
        } else {
            format!(
                "Media '{}' ({}, {} B).",
                resp.rel_path, resp.mime_type, resp.size_bytes
            )
        };
        self.last_media_stat = Some(resp.clone());
        Ok(resp)
    }

    /// Opens a canonical Wave 3 [`srx_kit::ToolId`] in its orthogonal mount region.
    pub fn open_tool(&mut self, tool: srx_kit::ToolId) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            let cap = srx_kit::surface_tool_capability(srx_kit::SurfaceToolKind::TvKiosk, tool);
            if cap == srx_kit::ToolCapability::Unavailable || tool == srx_kit::ToolId::Terminal {
                return Err(SurfaceError::TvKioskReadOnly);
            }
        }
        let t0 = std::time::Instant::now();
        let was_inspector_open = self.inspector_open;
        let prev_drawer_tool = self.active_drawer_tool;
        match tool {
            srx_kit::ToolId::OpenFile => {
                self.active_tab = DesktopTab::Editor;
                self.active_input = InputTarget::QuickOpen;
                self.status_message =
                    "Jump Anywhere active. Type to filter, Enter to open.".to_owned();
                self.mark_region_dirty(PartRegion::MainStage);
            }
            srx_kit::ToolId::Review => {
                self.active_drawer_tool = srx_kit::ToolId::Review;
                self.inspector_tab = InspectorTab::Diff;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::Terminal => {
                if !self.terminal_drawer_open {
                    self.toggle_terminal_drawer();
                } else {
                    self.active_input = InputTarget::TerminalLive;
                    self.mark_region_dirty(PartRegion::TerminalDock);
                }
            }
            srx_kit::ToolId::Browser => {
                self.active_drawer_tool = srx_kit::ToolId::Browser;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Browser;
                self.active_tab = DesktopTab::Preview;
                if self.shell.live_state().connected {
                    let _ = self.probe_webview_health();
                }
                self.status_message =
                    "Browser tool active (@eN preview; OS Open in Browser for live sites)."
                        .to_owned();
                self.mark_region_dirty(PartRegion::MainStage);
            }
            srx_kit::ToolId::Media => {
                self.active_drawer_tool = srx_kit::ToolId::Media;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
                self.active_tab = DesktopTab::Preview;
                self.status_message =
                    "Media tool active (inline rasters <= 10 MiB; OS Open in Viewer for PDF/A/V)."
                        .to_owned();
                self.mark_region_dirty(PartRegion::MainStage);
            }
            srx_kit::ToolId::Plugins => {
                self.active_drawer_tool = srx_kit::ToolId::Plugins;
                self.inspector_tab = InspectorTab::Plugins;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::BackgroundTasks => {
                self.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
                self.inspector_tab = InspectorTab::Agents;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                if self.shell.live_state().connected {
                    let _ = self.refresh_bg_tasks_summary(false);
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
            srx_kit::ToolId::BlockStack => {
                self.active_drawer_tool = srx_kit::ToolId::BlockStack;
                if !self.inspector_open {
                    self.push_focus_frame(PartRegion::MainStage, None);
                    self.inspector_open = true;
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.persist_workbench_layout();
            }
        }
        if matches!(
            tool,
            srx_kit::ToolId::Review
                | srx_kit::ToolId::Plugins
                | srx_kit::ToolId::BackgroundTasks
                | srx_kit::ToolId::BlockStack
        ) {
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            let ts_ms =
                u64::try_from(self.morph_clock_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if !was_inspector_open && self.inspector_open {
                self.shell.record_shell_perf(
                    srx_kit::ShellPerfMetric::DrawerOpenUs,
                    elapsed_us,
                    ts_ms,
                );
            } else if was_inspector_open
                && self.inspector_open
                && prev_drawer_tool != self.active_drawer_tool
            {
                self.shell.record_shell_perf(
                    srx_kit::ShellPerfMetric::DrawerSwitchUs,
                    elapsed_us,
                    ts_ms,
                );
            }
            if !self.inspector_open || prev_drawer_tool != self.active_drawer_tool {
                let _ = self.shell.sample_and_enforce_pss_budget(
                    self.inspector_open || self.terminal_drawer_open,
                    ts_ms,
                );
            }
        }
        Ok(())
    }

    /// Saves a focus frame onto [`Self::focus_restore_stack`].
    pub fn push_focus_frame(&mut self, region: PartRegion, drawer_tool: Option<srx_kit::ToolId>) {
        self.focus_restore_stack.push(srx_kit::FocusFrame {
            region,
            drawer_tool,
            focus_token: 0,
        });
    }

    /// Restores the latest still-valid focus frame or falls back to `PartRegion::MainStage`.
    pub fn restore_focus_frame(&mut self) -> srx_kit::FocusFrame {
        let sidebar_open = !self.sidebar_collapsed;
        let inspector_open = self.inspector_open;
        let terminal_open = self.terminal_drawer_open;
        self.focus_restore_stack
            .pop_valid(|frame| match frame.region {
                PartRegion::WorkspaceRail => sidebar_open,
                PartRegion::DiffDrawer => inspector_open,
                PartRegion::TerminalDock => terminal_open,
                PartRegion::MainStage | PartRegion::TopBar | PartRegion::StatusBar | _ => true,
            })
    }

    /// Toggles the collapsible right inspector and optionally switches its active tab.
    pub fn toggle_inspector(&mut self, tab: Option<InspectorTab>) {
        let t0 = std::time::Instant::now();
        let was_open = self.inspector_open;
        let prev_tab = self.inspector_tab;
        if let Some(t) = tab {
            if self.inspector_open && self.inspector_tab == t {
                self.inspector_open = false;
            } else {
                self.inspector_tab = t;
                self.inspector_open = true;
            }
        } else {
            self.inspector_open = !self.inspector_open;
        }
        if !was_open && self.inspector_open {
            self.push_focus_frame(PartRegion::MainStage, None);
        } else if was_open && !self.inspector_open {
            let _ = self.restore_focus_frame();
        }
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.persist_workbench_layout();
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let ts_ms = u64::try_from(self.morph_clock_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !was_open && self.inspector_open {
            self.shell
                .record_shell_perf(srx_kit::ShellPerfMetric::DrawerOpenUs, elapsed_us, ts_ms);
        } else if was_open && self.inspector_open && prev_tab != self.inspector_tab {
            self.shell.record_shell_perf(
                srx_kit::ShellPerfMetric::DrawerSwitchUs,
                elapsed_us,
                ts_ms,
            );
        }
        if !self.inspector_open || prev_tab != self.inspector_tab {
            let _ = self.shell.sample_and_enforce_pss_budget(
                self.inspector_open || self.terminal_drawer_open,
                ts_ms,
            );
        }
    }

    /// Opens the `Cmd+K` Command Palette overlay while remembering prior focus.
    pub fn open_palette(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
        {
            self.prior_input = self.active_input;
            let region = if self.active_input == InputTarget::TerminalLive {
                PartRegion::TerminalDock
            } else {
                PartRegion::MainStage
            };
            let tool = self.current_drawer_tool();
            self.push_focus_frame(region, tool);
        }
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        if !self.shell.overlays.contains(OverlayKind::Palette) {
            self.shell.overlays.push(OverlayKind::Palette);
        }
        self.settings_open = false;
        self.morph_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
            self.persist_quota_panel();
        }
        self.palette_open = true;
        self.palette_query.clear();
        self.palette_selected = 0;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Opens the `Settings` modal overlay while remembering prior focus.
    pub fn open_settings(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
        {
            self.prior_input = self.active_input;
            let region = if self.active_input == InputTarget::TerminalLive {
                PartRegion::TerminalDock
            } else {
                PartRegion::MainStage
            };
            let tool = self.current_drawer_tool();
            self.push_focus_frame(region, tool);
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        if !self.shell.overlays.contains(OverlayKind::Modal) {
            self.shell.overlays.push(OverlayKind::Modal);
        }
        self.palette_open = false;
        self.morph_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
            self.persist_quota_panel();
        }
        self.settings_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::SettingsSearch;
    }

    /// Opens the adaptive fidelity popover overlay while remembering prior focus.
    pub fn open_morph_popover(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks morph changes.".to_owned();
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        if !self.shell.overlays.contains(OverlayKind::MorphPopover) {
            self.shell.overlays.push(OverlayKind::MorphPopover);
        }
        self.palette_open = false;
        self.settings_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
            self.persist_quota_panel();
        }
        self.morph_popover_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Toggles the adaptive fidelity popover overlay.
    pub fn toggle_morph_popover(&mut self) {
        if self.morph_popover_open {
            self.close_overlays();
        } else {
            self.open_morph_popover();
        }
    }

    /// Opens the interactive Subscription Quota and Account Pool popover overlay.
    pub fn open_quota_popover(&mut self) {
        if self.approval_capsule_open {
            return;
        }
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        self.palette_open = false;
        self.settings_open = false;
        self.morph_popover_open = false;
        self.quota_panel.popover_open = true;
        self.ime_state.clear();
        self.active_input = InputTarget::None;
        self.persist_quota_panel();
    }

    /// Toggles the interactive Subscription Quota and Account Pool popover overlay.
    pub fn toggle_quota_popover(&mut self) {
        if self.quota_panel.popover_open {
            self.close_overlays();
        } else {
            self.open_quota_popover();
        }
    }

    /// Selects the active rolling quota window and persists sidecar `quota-panel.v1.json`.
    pub fn select_quota_window(&mut self, window: &str) {
        let mut next = self.quota_panel.clone();
        next.selected_window = window.to_owned();
        self.quota_panel = next.sanitized();
        self.persist_quota_panel();
    }

    /// Selects the explicit scope applied by manual account switches.
    pub fn set_quota_override_scope(&mut self, scope: QuotaOverrideScope) {
        self.quota_override_scope = scope;
    }

    /// Switches the active account using the currently selected [`QuotaOverrideScope`].
    pub fn run_scoped_quota_switch(&mut self, provider: &str, account_fp: &str) {
        self.run_quota_pool_action("switch", provider, account_fp);
        if self.shell.is_kiosk_tv() || self.status_message.starts_with("Pool action failed") {
            return;
        }
        self.status_message = match self.quota_override_scope {
            QuotaOverrideScope::PinThread => format!("Pinned {account_fp} for this thread."),
            QuotaOverrideScope::NextTurn => format!("Queued {account_fp} for next turn."),
            QuotaOverrideScope::SetDefault => format!("Set {account_fp} as default."),
        };
    }

    /// Compares the latest active account against the prior snapshot and records a rotation notice.
    pub fn observe_quota_rotation(&mut self) {
        let live = self.shell.live_state();
        let Some(summary) = live.quota_summary.as_ref() else {
            return;
        };
        let Some(fp) = summary.active_account_fp.as_deref() else {
            return;
        };
        let provider = summary
            .active_provider
            .as_deref()
            .unwrap_or("provider")
            .to_owned();
        let label = live
            .pool_status
            .as_ref()
            .and_then(|pool| {
                pool.accounts
                    .iter()
                    .find(|a| a.account_fp == fp)
                    .map(|a| a.handle_label.clone())
            })
            .unwrap_or_else(|| fp.to_owned());

        if let Some((prev_prov, prev_fp, prev_label)) = self.last_active_account.as_ref()
            && prev_fp != fp
        {
            let prev_acct = live
                .pool_status
                .as_ref()
                .and_then(|pool| pool.accounts.iter().find(|a| a.account_fp == *prev_fp));
            let trigger = if let Some(acct) = prev_acct {
                if let Some(reason) = acct.reason_code.as_deref() {
                    reason.to_owned()
                } else if acct.status == "quarantined" {
                    "403 permanent quarantine".to_owned()
                } else if acct.status == "reauth_required" {
                    "401 re-auth required".to_owned()
                } else if acct.status == "cooldown" {
                    "rate-limit cooldown".to_owned()
                } else if acct.draining {
                    "soft-cap draining".to_owned()
                } else {
                    "pool rotation".to_owned()
                }
            } else {
                "pool rotation".to_owned()
            };
            self.rotation_notice = Some(RotationNotice {
                provider: prev_prov.clone(),
                from_account_fp: prev_fp.clone(),
                from_label: prev_label.clone(),
                to_account_fp: fp.to_owned(),
                to_label: label.clone(),
                trigger,
                dismissed: false,
            });
        }
        self.last_active_account = Some((provider, fp.to_owned(), label));
    }

    /// Dismisses the active inline rotation notice in the thread stage.
    pub fn dismiss_rotation_notice(&mut self) {
        if let Some(notice) = self.rotation_notice.as_mut() {
            notice.dismissed = true;
        }
    }

    /// Requests switching back to the prior account recorded in the active rotation notice.
    pub fn pin_back_rotated_account(&mut self) {
        let Some(notice) = self.rotation_notice.clone() else {
            return;
        };
        self.run_quota_pool_action("switch", &notice.provider, &notice.from_account_fp);
        if !self.shell.is_kiosk_tv() {
            self.dismiss_rotation_notice();
        }
    }

    /// Marks the rotated successor account as draining so warm threads stay paused on it.
    pub fn pause_rotated_account(&mut self) {
        let Some(notice) = self.rotation_notice.clone() else {
            return;
        };
        self.run_quota_pool_action("drain", &notice.provider, &notice.to_account_fp);
        if !self.shell.is_kiosk_tv() {
            self.dismiss_rotation_notice();
        }
    }

    /// Dispatches a credential pool action via `srxd` (`CMD_POOL_ACTION`, blocked in TV kiosk).
    pub fn run_quota_pool_action(&mut self, action: &str, provider: &str, account_fp: &str) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks account pool mutations.".to_owned();
            return;
        }
        let req = srx_proto::PoolActionReq {
            action: action.to_owned(),
            provider: provider.to_owned(),
            account_fp: account_fp.to_owned(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: Some("desktop_gui".to_owned()),
        };
        match self
            .shell
            .dispatch_live_action(DesktopLiveAction::PoolAction(req))
        {
            Ok(crate::daemon::DesktopLiveResult::PoolAction(resp)) => {
                self.status_message = format!(
                    "Pool action '{}' applied to {} (rev {}).",
                    resp.action, resp.account_fp, resp.quota_revision
                );
                self.refresh_daemon();
            }
            Ok(_) => {
                self.status_message = format!("Pool action '{action}' completed.");
            }
            Err(err) => {
                self.status_message = format!("Pool action failed: {err}");
            }
        }
    }

    /// Opens the `Settings` modal overlay focused on a specific section.
    pub fn open_settings_section(&mut self, section: SettingsSection) {
        if self.approval_capsule_open {
            return;
        }
        self.settings_section = section;
        self.open_settings();
    }

    /// Closes palette, settings, morph, and quota popover overlays and restores prior keyboard focus.
    ///
    /// Never dismisses a sealed `OverlayKind::ApprovalCard` (`VER-SURF-27`).
    pub fn close_overlays(&mut self) {
        if self.palette_open
            || self.settings_open
            || self.morph_popover_open
            || self.quota_panel.popover_open
        {
            self.shell.overlays.dismiss(OverlayKind::Palette);
            self.shell.overlays.dismiss(OverlayKind::Modal);
            self.shell.overlays.dismiss(OverlayKind::MorphPopover);
            self.palette_open = false;
            self.settings_open = false;
            self.morph_popover_open = false;
            if self.quota_panel.popover_open {
                self.quota_panel.popover_open = false;
                self.persist_quota_panel();
            }
            self.ime_state.clear();
            let _ = self.restore_focus_frame();
            self.active_input = self.prior_input;
        }
    }

    /// Validates and stages an `srx://thread/` deep link without auto-joining.
    pub fn open_thread_deep_link(
        &mut self,
        raw: &str,
        now_ms: u64,
        egress: srx_proto::EgressTier,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        match self
            .deep_link_guard
            .validate_with_egress(raw, now_ms, egress)?
        {
            crate::security::DeepLinkAction::JoinThread {
                thread_id,
                relay_url,
                ..
            } => {
                if relay_url.is_empty() {
                    return Err(SurfaceError::Platform(
                        "thread deep link requires a validated self-hosted relay".to_owned(),
                    ));
                }
                self.pending_thread_join = Some(PendingThreadJoin {
                    thread_id,
                    relay_url,
                    opened_at: std::time::Instant::now(),
                });
                self.status_message = "Confirm thread join after 500 ms safety dwell.".to_owned();
                Ok(())
            }
            _ => Err(SurfaceError::Platform(
                "expected srx://thread/ deep link".to_owned(),
            )),
        }
    }

    /// Confirms a staged `srx://thread/` join once `elapsed_ms >= 500 ms`.
    pub fn confirm_pending_thread_join(&mut self, elapsed_ms: u64) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if elapsed_ms < crate::security::DEEP_LINK_MIN_DWELL_MS {
            return Err(SurfaceError::Platform(format!(
                "thread join blocked: {} ms dwell remaining",
                crate::security::DEEP_LINK_MIN_DWELL_MS.saturating_sub(elapsed_ms)
            )));
        }
        let Some(pending) = self.pending_thread_join.clone() else {
            return Err(SurfaceError::Platform("no pending thread join".to_owned()));
        };
        self.zed_collab.set_relay_url(&pending.relay_url, false)?;
        self.execute_palette_action("collab: join room")?;
        self.pending_thread_join = None;
        Ok(())
    }

    /// Cancels any staged `srx://thread/` join confirmation modal.
    pub fn cancel_pending_thread_join(&mut self) {
        self.pending_thread_join = None;
        self.status_message = "Cancelled thread join.".to_owned();
    }

    /// Fetches bounded remote peer cursors from `srxd` and updates `self.zed_collab`.
    pub fn sync_collab_peer_cursors(&mut self) -> Result<usize, SurfaceError> {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Ok(0);
        };
        let resp = DesktopDaemonClient::new(dir).collab_peer_cursors(
            &srx_proto::CollabPeerCursorsReq {
                room_id: self.zed_delta.active_worktree_id.clone(),
                doc_id: None,
            },
        )?;
        let mut applied = 0usize;
        for dto in resp.cursors {
            let mut peer_id = String::with_capacity(64);
            for b in dto.node_id {
                use std::fmt::Write as _;
                let _ = write!(&mut peer_id, "{b:02x}");
            }
            let presence = crate::zed_collab::UiPeerPresence {
                peer_id,
                display_name: dto.device_label,
                doc_path: dto.doc_id,
                line: dto.line as usize,
                col: dto.col as usize,
                muted: false,
                deafened: false,
            };
            if self.zed_collab.upsert_peer_presence(presence).is_ok() {
                applied = applied.saturating_add(1);
            }
        }
        Ok(applied)
    }

    /// Opens the sealed `Cedar` approval overlay (`SafetyCapsule`) without stealing prior focus.
    pub fn open_approval_capsule(&mut self) {
        if !self.palette_open
            && !self.settings_open
            && !self.morph_popover_open
            && !self.quota_panel.popover_open
            && !self.approval_capsule_open
        {
            self.prior_input = self.active_input;
        }
        self.shell.overlays.dismiss(OverlayKind::Palette);
        self.shell.overlays.dismiss(OverlayKind::Modal);
        self.shell.overlays.dismiss(OverlayKind::MorphPopover);
        self.palette_open = false;
        self.settings_open = false;
        self.morph_popover_open = false;
        if self.quota_panel.popover_open {
            self.quota_panel.popover_open = false;
            self.persist_quota_panel();
        }
        if !self.shell.overlays.contains(OverlayKind::ApprovalCard) {
            self.shell.overlays.push(OverlayKind::ApprovalCard);
        }
        self.approval_capsule_open = true;
        self.approval_esc_hint_visible = false;
        self.approval_selected = 0;
        self.approval_dwell_started_at = Some(std::time::Instant::now());
        self.ime_state.clear();
        self.active_input = InputTarget::None;
    }

    /// Minimizes the approval capsule back to the titlebar beacon without approving or denying.
    pub fn minimize_approval_capsule(&mut self) {
        if self.approval_capsule_open {
            self.shell.overlays.dismiss(OverlayKind::ApprovalCard);
            self.approval_capsule_open = false;
            self.approval_esc_hint_visible = false;
            self.approval_dwell_started_at = None;
            self.ime_state.clear();
            self.active_input = self.prior_input;
            self.status_message = "Approval minimized to titlebar beacon (Alt+A).".to_owned();
        }
    }

    /// Toggles the sealed `Cedar` approval overlay (`Alt+A`).
    pub fn toggle_approval_capsule(&mut self) {
        if self.approval_capsule_open {
            self.minimize_approval_capsule();
        } else {
            self.open_approval_capsule();
        }
    }

    /// Toggles Zen Mode through `IdeWorkbenchController` and syncs/restores chrome visibility.
    pub fn toggle_zen_mode(&mut self) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let entering = !self.shell.ide().zen_mode.active;
        if entering {
            self.zen_saved_sidebar_collapsed = Some(self.sidebar_collapsed);
            self.shell.ide_mut().secondary_sidebar.visible = self.inspector_open;
            self.shell.ide_mut().bottom_panel.visible = self.terminal_drawer_open;
        }
        self.shell
            .dispatch_ide_action(crate::ide::IdeAction::ToggleZenMode)?;
        let active = self.shell.ide().zen_mode.active;
        if active {
            self.sidebar_collapsed = true;
            self.inspector_open = false;
            self.terminal_drawer_open = false;
            self.status_message = "Entered Zen Mode.".to_owned();
        } else {
            self.sidebar_collapsed = self.zen_saved_sidebar_collapsed.take().unwrap_or(false);
            self.inspector_open = self.shell.ide().secondary_sidebar.visible;
            self.terminal_drawer_open = self.shell.ide().bottom_panel.visible;
            self.status_message = "Exited Zen Mode.".to_owned();
        }
        Ok(active)
    }

    /// Toggles Sublime Distraction-Free Mode while preserving `SafetyCapsuleLock` overlays.
    pub fn toggle_distraction_free(&mut self) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self.distraction_free {
            self.df_saved_chrome = Some((
                self.sidebar_collapsed,
                self.inspector_open,
                self.terminal_drawer_open,
            ));
            self.distraction_free = true;
            self.sidebar_collapsed = true;
            self.inspector_open = false;
            self.terminal_drawer_open = false;
            self.shell.distraction_free = true;
            self.shell.ide_mut().distraction_free = true;
            self.status_message = "Entered Distraction-Free Mode.".to_owned();
        } else {
            self.distraction_free = false;
            let (sb, insp, term) = self.df_saved_chrome.take().unwrap_or((false, false, false));
            self.sidebar_collapsed = sb;
            self.inspector_open = insp;
            self.terminal_drawer_open = term;
            self.shell.distraction_free = false;
            self.shell.ide_mut().distraction_free = false;
            self.status_message = "Exited Distraction-Free Mode.".to_owned();
        }
        Ok(self.distraction_free)
    }

    /// Toggles a bookmark on the active cursor line.
    pub fn toggle_bookmark(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let added = doc.toggle_bookmark_at_cursor();
        let line_no = doc.cursor_line + 1;
        self.workspace.sync_active_doc_into_map();
        self.status_message = if added {
            format!("Bookmark added on line {line_no}.")
        } else {
            format!("Bookmark removed from line {line_no}.")
        };
        Ok(added)
    }

    /// Jumps to the next bookmarked line in the active document, wrapping around.
    pub fn next_bookmark(&mut self) -> Result<Option<usize>, SurfaceError> {
        let target = {
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Err(SurfaceError::Platform(
                    "no active editor document".to_owned(),
                ));
            };
            doc.next_bookmark()
        };
        if let Some(line_idx) = target {
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.push_soft_undo();
            }
            self.select_editor_line(line_idx)?;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.sync_cursor_state_from_line_col();
            }
            self.workspace.editor_scroll_line =
                line_idx.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
            self.workspace.sync_active_doc_into_map();
            self.status_message = format!("Jumped to bookmark on line {}.", line_idx + 1);
        } else {
            self.status_message = "No bookmarks in active document.".to_owned();
        }
        Ok(target)
    }

    /// Jumps to the previous bookmarked line in the active document, wrapping around.
    pub fn prev_bookmark(&mut self) -> Result<Option<usize>, SurfaceError> {
        let target = {
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Err(SurfaceError::Platform(
                    "no active editor document".to_owned(),
                ));
            };
            doc.prev_bookmark()
        };
        if let Some(line_idx) = target {
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.push_soft_undo();
            }
            self.select_editor_line(line_idx)?;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.sync_cursor_state_from_line_col();
            }
            self.workspace.editor_scroll_line =
                line_idx.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
            self.workspace.sync_active_doc_into_map();
            self.status_message = format!("Jumped to bookmark on line {}.", line_idx + 1);
        } else {
            self.status_message = "No bookmarks in active document.".to_owned();
        }
        Ok(target)
    }

    /// Clears all bookmarks in the active document.
    pub fn clear_bookmarks(&mut self) -> Result<(), SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.clear_bookmarks();
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Cleared all bookmarks.".to_owned();
        Ok(())
    }

    /// Steps backward one cursor selection snapshot without modifying buffer text.
    pub fn soft_undo(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let changed = doc.soft_undo();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Soft undo restored prior cursor.".to_owned()
        } else {
            "Nothing to soft undo.".to_owned()
        };
        Ok(changed)
    }

    /// Steps forward one cursor selection snapshot without modifying buffer text.
    pub fn soft_redo(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let changed = doc.soft_redo();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Soft redo restored cursor.".to_owned()
        } else {
            "Nothing to soft redo.".to_owned()
        };
        Ok(changed)
    }

    /// Starts or stops declarative macro recording on the active document.
    pub fn toggle_macro_recording(&mut self) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let recording = doc.toggle_macro_recording();
        let step_count = doc.last_macro.as_ref().map(|m| m.steps.len()).unwrap_or(0);
        self.workspace.sync_active_doc_into_map();
        self.status_message = if recording {
            "Macro recording started.".to_owned()
        } else {
            format!("Macro recording stopped ({step_count} step(s)).")
        };
        Ok(recording)
    }

    /// Replays the most recently recorded declarative macro on the active document.
    pub fn play_last_macro(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let executed = doc.play_last_macro(kiosk)?;
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Replayed macro ({executed} step(s)).");
        Ok(executed)
    }

    /// Evaluates a compound Sublime Goto Anything query (`file@sym:line:col`, `#word`, `##word`).
    pub fn run_compound_goto(&mut self, raw: &str) -> Result<(), SurfaceError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let parsed = srx_editor::CompoundGotoQuery::parse(trimmed, |candidate| {
            self.workspace.files.iter().any(|f| f.rel_path == candidate)
        });
        if !parsed.file_query.is_empty() {
            let exact = self
                .workspace
                .files
                .iter()
                .find(|f| f.rel_path == parsed.file_query)
                .map(|f| f.rel_path.clone());
            let target_rel = exact.or_else(|| {
                self.workspace
                    .files
                    .iter()
                    .filter_map(|f| {
                        srx_editor::score_fuzzy(&parsed.file_query, &f.rel_path)
                            .map(|m| (m.score, f.rel_path.clone()))
                    })
                    .max_by_key(|(score, _)| *score)
                    .map(|(_, rel)| rel)
            });
            if let Some(rel) = target_rel {
                self.open_workspace_file(&rel)?;
            } else {
                self.status_message = format!("No file matching '{}'.", parsed.file_query);
                return Ok(());
            }
        }
        self.active_tab = DesktopTab::Editor;
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.push_soft_undo();
        }
        if let Some(line_1based) = parsed.line {
            let target_line = usize::try_from(line_1based.saturating_sub(1)).unwrap_or(0);
            self.select_editor_line(target_line)?;
            if let Some(col_1based) = parsed.col
                && let Some(doc) = self.workspace.active_doc.as_mut()
            {
                doc.cursor_col = usize::try_from(col_1based.saturating_sub(1)).unwrap_or(0);
                doc.sync_cursor_state_from_line_col();
            }
            let max_start = self
                .workspace
                .active_doc
                .as_ref()
                .map(|d| d.line_count().saturating_sub(1))
                .unwrap_or(0);
            self.workspace.editor_scroll_line = target_line
                .saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2)
                .min(max_start);
            self.workspace.sync_active_doc_into_map();
            self.status_message = if let Some(col) = parsed.col {
                format!("Goto line {line_1based}, col {col}.")
            } else {
                format!("Goto line {line_1based}.")
            };
        } else if let Some(sym) = parsed.symbol {
            let sym_lower = sym.to_ascii_lowercase();
            let decl_prefixes = [
                "fn ",
                "struct ",
                "enum ",
                "trait ",
                "impl ",
                "mod ",
                "const ",
                "type ",
                "class ",
                "def ",
                "function ",
            ];
            let matched = self.workspace.active_doc.as_ref().and_then(|doc| {
                let mut fallback = None;
                for (ln_1, text) in doc.visible_lines(0, doc.line_count()) {
                    let lower = text.trim_start().to_ascii_lowercase();
                    if lower.contains(&sym_lower) {
                        if decl_prefixes.iter().any(|p| lower.contains(p)) {
                            return Some(ln_1.saturating_sub(1));
                        }
                        if fallback.is_none() {
                            fallback = Some(ln_1.saturating_sub(1));
                        }
                    }
                }
                fallback
            });
            if let Some(target_line) = matched {
                self.select_editor_line(target_line)?;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.sync_cursor_state_from_line_col();
                }
                self.workspace.editor_scroll_line =
                    target_line.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
                self.workspace.sync_active_doc_into_map();
                self.status_message = format!("Goto symbol '@{sym}' at line {}.", target_line + 1);
            } else {
                self.status_message = format!("Symbol '@{sym}' not found.");
            }
        } else if let Some(word) = parsed.word {
            if parsed.workspace_word {
                self.workspace.workspace_search_query = word;
                let _ = self.run_workspace_search()?;
            } else {
                let hits = self.search_active_document(&word);
                if hits > 0
                    && let Some(first) = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| d.search_matches.first().cloned())
                    && let Some(line_idx) = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| d.buffer.byte_to_line(first.range.start).ok())
                        .and_then(|ln| usize::try_from(ln).ok())
                {
                    self.select_editor_line(line_idx)?;
                    if let Some(doc) = self.workspace.active_doc.as_mut() {
                        doc.sync_cursor_state_from_line_col();
                    }
                    self.workspace.editor_scroll_line =
                        line_idx.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
                    self.workspace.sync_active_doc_into_map();
                }
            }
        }
        Ok(())
    }

    /// Passively imports a `.sublime-keymap` JSONC document into `imported_sublime_rules`.
    pub fn import_sublime_keymap_text(
        &mut self,
        raw_jsonc: &str,
    ) -> Result<srx_kit::ImportReport, SurfaceError> {
        let (rules, report) = srx_kit::import_sublime_keymap_jsonc(raw_jsonc)
            .map_err(|e| SurfaceError::Platform(format!("sublime keymap import failed: {e}")))?;
        self.imported_sublime_rules = rules;
        self.last_sublime_import_report = Some(report.clone());
        self.status_message = format!(
            "Sublime keymap: {} imported, {} skipped, {} blocked.",
            report.imported_count,
            report.skipped_commands.len(),
            report.blocked_safety_chords.len()
        );
        Ok(report)
    }

    /// Selects the active non-modal keymap preset (`Cua` or `Sublime`).
    pub fn set_keymap_preset(&mut self, preset: srx_kit::KeymapPreset) {
        self.keymap_preset = preset;
        if preset == srx_kit::KeymapPreset::Sublime
            && let Some(doc) = self.workspace.active_doc.as_mut()
        {
            doc.set_keymap_mode(KeymapMode::Cua);
        }
        self.status_message = match preset {
            srx_kit::KeymapPreset::Cua => "Keymap set to Standard (CUA).".to_owned(),
            srx_kit::KeymapPreset::Sublime => "Keymap set to Sublime.".to_owned(),
        };
    }

    /// Hydrates `self.zed_delta` from a live `srxd` daemon snapshot when connected (`CMD_DELTA_SNAPSHOT`).
    pub fn sync_delta_from_daemon(&mut self) -> Result<usize, SurfaceError> {
        #[cfg(unix)]
        {
            let Some(sd) = self.shell.daemon_state_dir() else {
                return Ok(self.zed_delta.ops().len());
            };
            let _ = self.dispatch_bg_ipc(move || {
                let client = crate::daemon::DesktopDaemonClient::new(sd);
                let result = client.delta_snapshot();
                Box::new(move |view| match result {
                    Ok(snap) => view.zed_delta.apply_daemon_snapshot(&snap),
                    Err(e) => view.status_message = format!("Delta sync failed: {e}"),
                })
            });
            Ok(self.zed_delta.ops().len())
        }
        #[cfg(not(unix))]
        {
            Ok(self.zed_delta.ops().len())
        }
    }

    fn sync_delta_record_op(
        &self,
        author: &UiDeltaAuthor,
        file_path: &str,
        line_start: usize,
        line_end: usize,
        line_delta: isize,
        summary: &str,
    ) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let (author_kind, author_label, acp_source) = match author {
                UiDeltaAuthor::Human(name) => ("human".to_owned(), name.clone(), None),
                UiDeltaAuthor::Agent {
                    model,
                    profile,
                    acp_source,
                } => (
                    "agent".to_owned(),
                    format!("{model}/{profile}"),
                    acp_source.clone(),
                ),
            };
            let timestamp_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
            let start = line_start.max(1);
            let req = srx_proto::DeltaRecordOpReq {
                parent_op_ids: Vec::new(),
                thread_id: self.zed_delta.active_thread_id.clone(),
                turn_id: 0,
                worktree_id: self.zed_delta.active_worktree_id.clone(),
                author_kind,
                author_label,
                acp_source,
                change_id_hex: "gpui-edit".to_owned(),
                diff_bytes_b64: String::new(),
                prompt_text: String::new(),
                file_path: file_path.to_owned(),
                line_start: start,
                line_end: line_end.max(start),
                line_delta,
                summary: summary.to_owned(),
                timestamp_ns,
            };
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_record_op(&req);
                Box::new(|_| {})
            });
        }
        #[cfg(not(unix))]
        {
            let _ = (author, file_path, line_start, line_end, line_delta, summary);
        }
    }

    pub(crate) fn resolve_delta_comment(
        &mut self,
        cid: u64,
        resolved: bool,
    ) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_delta.resolve_comment(cid, resolved, kiosk)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let thread_id = self.zed_delta.active_thread_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_comment(
                    &srx_proto::DeltaCommentReq {
                        action: "resolve".to_owned(),
                        comment_id: Some(cid),
                        thread_id,
                        file_path: String::new(),
                        line_1based: 1,
                        op_id: 0,
                        author: "local-peer".to_owned(),
                        body: String::new(),
                        resolved,
                    },
                );
                Box::new(|_| {})
            });
        }
        self.status_message = if resolved {
            format!("Resolved review comment #{cid}.")
        } else {
            format!("Reopened review comment #{cid}.")
        };
        Ok(())
    }

    /// Returns filtered `(label, shortcut_or_hint, icon_name)` rows for the `Cmd+K` palette.
    pub fn filtered_palette_entries(&self) -> Vec<(String, String, &'static str)> {
        let (prefix, rest) = srx_kit::parse_quick_access_query(&self.palette_query);
        if prefix == srx_kit::QuickAccessPrefix::GotoLine {
            let trimmed = rest.trim();
            if let Ok(line_no) = trimmed.parse::<usize>()
                && line_no > 0
            {
                return vec![(
                    format!("Go to Line {line_no}"),
                    "Goto Line".to_owned(),
                    "code",
                )];
            }
            return vec![("Go to Line 1".to_owned(), "Goto Line".to_owned(), "code")];
        }
        if prefix == srx_kit::QuickAccessPrefix::DocSymbol {
            let needle = rest.trim().to_ascii_lowercase();
            let mut syms = Vec::new();
            if let Some(doc) = &self.workspace.active_doc {
                for seg in doc.breadcrumbs() {
                    if needle.is_empty() || seg.to_ascii_lowercase().contains(&needle) {
                        syms.push((seg, "Goto Symbol".to_owned(), "list"));
                    }
                }
                for (ln, text) in doc.visible_lines(0, 64) {
                    let t = text.trim();
                    if (t.starts_with("fn ")
                        || t.starts_with("pub fn ")
                        || t.starts_with("struct ")
                        || t.starts_with("pub struct ")
                        || t.starts_with("enum ")
                        || t.starts_with("pub enum "))
                        && (needle.is_empty() || t.to_ascii_lowercase().contains(&needle))
                    {
                        let label =
                            format!("L{}: {}", ln + 1, t.chars().take(48).collect::<String>());
                        syms.push((label, "Goto Symbol".to_owned(), "list"));
                        if syms.len() >= 18 {
                            break;
                        }
                    }
                }
            }
            return syms;
        }
        let q = rest.trim().to_ascii_lowercase();
        let commands: &[(&str, &str, &str)] = &[
            ("New Interactive Terminal", "Cmd+T", "terminal"),
            ("Toggle Terminal Split", "Cmd+\\", "split-h"),
            ("Toggle Left Rail", "Cmd+B", "panel-left"),
            ("Toggle Right Inspector", "Cmd+Shift+I", "panel-right"),
            ("Open Approvals & Gates", "Inspector", "shield"),
            ("Open Diff Review", "Inspector", "diff"),
            ("Open Plan & Board", "Inspector", "layers"),
            ("Open Agent Runs", "Inspector", "play"),
            ("Open Debug Panel", "Debug", "play"),
            ("Open Test Explorer", "Tests", "check"),
            ("Open Notebooks Panel", "Notebooks", "code"),
            ("Open WASI Plugins Panel", "Extensions", "layers"),
            ("Open Plugin Settings", "Settings", "package"),
            ("Open Keybindings & DX", "Settings", "command"),
            ("Settings: Open Profiles & Trust", "Settings", "shield"),
            ("Settings: Import VS Code Config", "Settings", "refresh"),
            ("Settings: Toggle Modified Only", "Settings", "list"),
            ("Settings: Toggle Raw View", "Settings", "code"),
            ("Marketplace: Browse Verified Hub Catalog", "Hub", "layers"),
            ("Open Settings (Themes, Fonts, CVD)", "Cmd+,", "settings"),
            ("Toggle Approval Capsule", "Alt+A", "shield"),
            ("Switch to ThreadFirst Mode", "Mode", "chat"),
            ("Switch to IdeFull Mode", "Mode", "code"),
            ("Open Proposals", "View", "layers"),
            ("Open Pairing Console", "Settings", "shield"),
            ("Open Diagnostics & Report", "Settings", "alert"),
            ("Open Report Composer", "Settings", "alert"),
            ("View: Toggle Zen Mode", "Zen", "maximize"),
            ("View: Toggle Minimap", "View", "list"),
            ("View: Toggle Breadcrumbs", "View", "list"),
            ("View: Toggle Sticky Scroll", "View", "list"),
            ("View: Toggle Outline", "View", "list"),
            ("Diff: Toggle Multi-File Diff", "Diff", "diff"),
            ("Panel: Terminal", "Terminal", "terminal"),
            ("Panel: Problems", "Problems", "alert"),
            ("Panel: Output", "Output", "list"),
            ("Panel: Debug Console", "Debug", "terminal"),
            ("Panel: Tasks", "Tasks", "play"),
            ("Panel: Processes", "Processes", "layers"),
            ("Preview: Markdown Sync", "Preview", "code"),
            ("Preview: Visual PDF", "Preview", "file"),
            ("Preview: Media Carousel", "Preview", "file"),
            ("Preview: Simple Browser", "Preview", "globe"),
            ("View: Toggle Centered Layout", "Layout", "maximize"),
            ("Layout: Save Current Named Layout", "Layout", "layers"),
            ("Editor: Resolve Conflict (Ours)", "Merge", "check"),
            ("Editor: Resolve Conflict (Theirs)", "Merge", "check"),
            ("Editor: Resolve Conflict (Both)", "Merge", "check"),
            ("LSP: Dismiss Popups", "LSP", "x"),
            ("Preview: PDF Next Page", "Preview", "chevron-right"),
            ("Preview: PDF Prev Page", "Preview", "chevron-left"),
            ("Preview: PDF Zoom In", "Preview", "plus"),
            ("Preview: PDF Zoom Out", "Preview", "minus"),
            ("Preview: Next Media Item", "Preview", "chevron-right"),
            ("Preview: Toggle Markdown Sync", "Preview", "refresh"),
            ("Workspace: Toggle Trust", "Trust", "shield"),
            ("Profile: Cycle Active Profile", "Profile", "layers"),
            ("Editor: Pin / Unpin Active Tab", "Tab", "layers"),
            ("Editor: Split Group Vertical", "Split", "split-v"),
            ("Cycle Color Theme", "Appearance", "refresh"),
            ("Toggle CVD-Safe Palette", "Accessibility", "shield"),
            ("Set Morph Level", "Fidelity", "layers"),
            ("Quota: Open Popover", "Quota", "gauge"),
            ("Morph Level: Auto", "Fidelity", "layers"),
            ("Morph Level: Flat (F2)", "Fidelity", "layers"),
            ("Morph Level: Balanced (F3)", "Fidelity", "layers"),
            ("Morph Level: Full (F4)", "Fidelity", "layers"),
            ("Sync Daemon State", "srxd", "refresh"),
            ("Editor: Undo", "Cmd+Z", "undo"),
            ("Editor: Redo", "Cmd+Shift+Z", "redo"),
            ("Editor: Toggle Fold", "Fold", "chevron-right"),
            ("Editor: Fold All", "Fold", "chevron-right"),
            ("Editor: Unfold All", "Fold", "chevron-down"),
            ("Editor: Keymap Standard", "Keymap", "code"),
            ("Editor: Keymap Sublime", "Keymap", "code"),
            ("Editor: Keymap Vim", "Keymap", "code"),
            ("Editor: Keymap Helix", "Keymap", "code"),
            (
                "View: Toggle Distraction-Free Mode",
                "Shift+F11",
                "maximize",
            ),
            ("Editor: Toggle Bookmark", "Cmd+F2", "layers"),
            ("Editor: Next Bookmark", "F2", "chevron-down"),
            ("Editor: Previous Bookmark", "Shift+F2", "chevron-up"),
            ("Editor: Clear Bookmarks", "Cmd+Shift+F2", "x"),
            ("Editor: Soft Undo", "Cmd+U", "undo"),
            ("Editor: Soft Redo", "Cmd+Shift+U", "redo"),
            ("Editor: Toggle Macro Recording", "Ctrl+Q", "play"),
            ("Editor: Play Last Macro", "Ctrl+Shift+Q", "play"),
            ("Tools: Open File", "Cmd+P", "file"),
            ("Tools: Review", "Drawer", "diff"),
            ("Tools: Terminal", "Cmd+J", "terminal"),
            ("Tools: Browser", "Drawer", "globe"),
            ("Tools: Media", "Drawer", "eye"),
            ("Tools: Plugins", "Drawer", "layers"),
            ("Tools: Background Tasks", "Drawer", "play"),
            ("Workspace: Split Pane Right", "Split", "split-h"),
            ("Workspace: Split Pane Down", "Split", "split-v"),
            ("Workspace: Close Pane", "Split", "x"),
            ("Workspace: Toggle Zoom", "Split", "maximize"),
            ("Workspace: Grow Left Rail", "Resize", "panel-left"),
            ("Workspace: Shrink Left Rail", "Resize", "panel-left"),
            ("Workspace: Grow Right Inspector", "Resize", "panel-right"),
            ("Workspace: Shrink Right Inspector", "Resize", "panel-right"),
            ("Workspace: Reset All Pane Splits", "Resize", "refresh"),
            ("Editor: Next Tab", "Tab", "chevron-right"),
            ("Editor: Previous Tab", "Tab", "chevron-left"),
            ("Workspace: Toggle Bottom Dock", "Dock", "terminal"),
            ("Workspace: Toggle Outline", "Outline", "list"),
            (
                "Agent: Cycle Profile (Write/Ask/Minimal)",
                "Agent",
                "shield",
            ),
            ("Edit Prediction: Accept Full", "Tab", "check"),
            ("Edit Prediction: Dismiss", "Esc", "x"),
            ("Debug: Step Over", "F10", "play"),
            ("Debug: Toggle Breakpoint", "F9", "alert"),
            ("REPL: Run Active Cell", "REPL", "terminal"),
            ("Remote: List Sessions", "SSH/WSL", "globe"),
            ("Extensions: Manage WASI Plugins", "WASI", "layers"),
            ("Collab: Follow / Unfollow Peer", "P2P", "users"),
            ("Collab: Toggle Call Mute", "Audio", "mic"),
            ("Collab: Toggle Call Deafen", "Audio", "mic"),
            ("Collab: Join Room", "P2P", "users"),
            ("Collab: Leave Room", "P2P", "users"),
            ("Collab: Sync Peer Cursors", "P2P", "refresh"),
            ("OpenCode: Toggle Steer / Queue", "Inbox", "chat"),
            ("OpenCode: Toggle Diff Unified / Split", "Diff", "diff"),
            ("OpenCode: Toggle Thinking Blocks", "Timeline", "eye"),
            ("OpenCode: Cycle Reasoning Effort", "Model", "cpu"),
            ("OpenCode: Cycle Agent Mode", "Agent", "cpu"),
            ("OpenCode: Stage / Clear Revert", "Revert", "undo"),
            ("OpenCode: Next DX Tip", "DX", "alert"),
            ("OpenCode: New Chat Session", "Session", "chat"),
            ("OpenCode: Fork Active Session", "Session", "chat"),
            (
                "OpenCode: Compact Session (20% Buffer)",
                "Session",
                "layers",
            ),
            ("OpenCode: Interrupt Active Turn", "Session", "alert"),
            (
                "OpenCode: Export Sanitized Snapshot",
                "Session",
                "arrow-right",
            ),
            ("OpenCode: Move Session to Repo", "Session", "arrow-right"),
            ("OpenCode: Archive Active Session", "Session", "alert"),
            ("OpenCode: Generate Mobile Pair QR", "Pairing", "shield"),
            ("OpenCode: Sync srxd State", "Daemon", "refresh"),
            ("OpenCode Settings: Providers", "42 Providers", "settings"),
            ("OpenCode Settings: Models", "Models", "settings"),
            ("OpenCode Settings: Permissions", "Cedar", "shield"),
            ("OpenCode Settings: Servers", "Machines", "globe"),
            ("OpenCode Settings: Secrets", "Keyring", "shield"),
            ("OpenCode Settings: About", "Diagnostics", "alert"),
            ("Thread Hub: New Thread", "T3", "chat"),
            ("Thread Hub: Cycle Provider / Model", "T3", "refresh"),
            ("Thread Hub: Save Turn Checkpoint", "T3", "layers"),
            ("Thread Hub: Revert Latest Checkpoint", "T3", "undo"),
            ("Thread Hub: Handoff to Next Provider", "T3", "arrow-right"),
            ("Thread Hub: Archive Active Thread", "T3", "trash"),
            ("Worktree: Commit Staged Changes", "Git", "check"),
            ("Worktree: Push Branch (Policy-Gated)", "Git", "arrow-right"),
            ("Worktree: Draft Pull Request", "Git", "diff"),
            ("Pairing: Approve Pending Device", "Security", "shield"),
            ("Zed: Toggle Relative Line Numbers", "Style", "list"),
            ("Zed: Toggle Inline Blame", "Delta", "git-branch"),
            ("Zed: Toggle Layout (IDE / Thread)", "Layout", "layers"),
            ("Zed: Cycle Base Keymap", "Keymap", "code"),
            ("Zed: Cycle Theme Mode", "Theme", "refresh"),
            ("Zed: Import Workspace Config (.zed)", "Config", "settings"),
            ("Task: Spawn", "Task", "play"),
            ("Task: Rerun Last", "Task", "refresh"),
            ("Debugger: Start (F4)", "Debug", "alert"),
            ("Editor: Insert Snippet", "Snippet", "code"),
            ("Editor: Inline Assistant Accept", "AI", "check"),
            ("Editor: Inline Assistant Reject", "AI", "x"),
            ("Edit Prediction: Accept Next Word", "Tab", "check"),
            ("Delta: Fork Virtual Worktree", "Delta", "fork"),
            ("Delta: Switch Virtual Worktree", "Delta", "git-branch"),
            ("Delta: Rewind Virtual Worktree", "Delta", "history"),
            ("Delta: Inspect Agent Blame", "Delta", "git-branch"),
            ("Delta: Add Review Comment", "Delta", "chat"),
            ("Delta: Share Self-Hosted Thread Link", "Delta", "globe"),
            ("Delta: Toggle Embedded Preview", "Delta", "globe"),
        ];
        let mut out = Vec::new();
        for &(label, hint, glyph) in commands {
            let lbl_lower = label.to_ascii_lowercase();
            let hint_lower = hint.to_ascii_lowercase();
            let prefix_ok = match prefix {
                srx_kit::QuickAccessPrefix::Debug => {
                    lbl_lower.contains("debug") || hint_lower.contains("debug")
                }
                srx_kit::QuickAccessPrefix::Extensions => {
                    lbl_lower.contains("extension")
                        || lbl_lower.contains("plugin")
                        || lbl_lower.contains("marketplace")
                        || hint_lower.contains("ext")
                        || hint_lower.contains("wasi")
                        || hint_lower.contains("hub")
                }
                srx_kit::QuickAccessPrefix::Terminal => {
                    lbl_lower.contains("terminal") || hint_lower.contains("term")
                }
                srx_kit::QuickAccessPrefix::View => {
                    lbl_lower.contains("view")
                        || lbl_lower.contains("open ")
                        || lbl_lower.contains("toggle ")
                        || hint_lower.contains("view")
                }
                _ => true,
            };
            if prefix_ok && (q.is_empty() || lbl_lower.contains(&q) || hint_lower.contains(&q)) {
                out.push((label.to_owned(), hint.to_owned(), glyph));
            }
        }
        if prefix == srx_kit::QuickAccessPrefix::File && !q.is_empty() {
            for entry in &self.workspace.files {
                if entry.rel_path.to_ascii_lowercase().contains(&q) {
                    out.push((entry.rel_path.clone(), "Open File".to_owned(), "file"));
                    if out.len() >= 18 {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Executes one entry from [`Self::filtered_palette_entries`].
    pub fn execute_palette_index(&mut self, index: usize) {
        let entries = self.filtered_palette_entries();
        let Some((label, hint, _)) = entries.get(index).cloned() else {
            return;
        };
        self.close_overlays();
        if hint == "Open File" {
            let res = self.open_workspace_file(&label);
            self.apply_action_status(res);
            return;
        }
        if hint == "Goto Line" {
            let line_1based = label
                .strip_prefix("Go to Line ")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(1);
            let res = self.select_editor_line(line_1based.saturating_sub(1));
            self.apply_action_status(res);
            return;
        }
        if hint == "Goto Symbol" {
            if let Some(rest) = label.strip_prefix('L')
                && let Some((num, _)) = rest.split_once(':')
                && let Ok(line_1based) = num.trim().parse::<usize>()
            {
                let res = self.select_editor_line(line_1based.saturating_sub(1));
                self.apply_action_status(res);
            } else {
                self.status_message = format!("Symbol: {label}.");
            }
            return;
        }
        match label.as_str() {
            "New Interactive Terminal" => self.new_terminal_and_focus(),
            "Toggle Terminal Split" => {
                self.cycle_center_split();
            }
            "Toggle Left Rail" => {
                self.sidebar_collapsed = !self.sidebar_collapsed;
            }
            "Toggle Right Inspector" => self.toggle_inspector(None),
            "Open Approvals & Gates" => {
                self.inspector_tab = InspectorTab::Approvals;
                self.inspector_open = true;
            }
            "Open Diff Review" => {
                self.inspector_tab = InspectorTab::Diff;
                self.inspector_open = true;
                let _ = self.load_selected_worktree_diff_via_daemon(false);
            }
            "Open Plan & Board" => {
                self.inspector_tab = InspectorTab::Plan;
                self.inspector_open = true;
                let _ = self.load_plan_graph();
            }
            "Open Agent Runs" => {
                self.inspector_tab = InspectorTab::Agents;
                self.inspector_open = true;
            }
            "Open Debug Panel" => {
                self.inspector_tab = InspectorTab::Debug;
                self.inspector_open = true;
            }
            "Open Test Explorer" => {
                self.inspector_tab = InspectorTab::Tests;
                self.inspector_open = true;
            }
            "Open Notebooks Panel" => {
                self.inspector_tab = InspectorTab::Notebooks;
                self.inspector_open = true;
            }
            "Open WASI Plugins Panel" => {
                self.inspector_tab = InspectorTab::Plugins;
                self.inspector_open = true;
            }
            "Marketplace: Browse Verified Hub Catalog" => {
                self.inspector_tab = InspectorTab::Plugins;
                self.inspector_open = true;
                self.refresh_marketplace();
            }
            "View: Toggle Zen Mode" => {
                let res = self.toggle_zen_mode().map(|_| ());
                self.apply_action_status(res);
            }
            "View: Toggle Minimap" => {
                let res = self.execute_palette_action("view: toggle minimap");
                self.apply_action_status(res);
            }
            "View: Toggle Breadcrumbs" => {
                let res = self.execute_palette_action("view: toggle breadcrumbs");
                self.apply_action_status(res);
            }
            "View: Toggle Sticky Scroll" => {
                let res = self.execute_palette_action("view: toggle sticky scroll");
                self.apply_action_status(res);
            }
            "View: Toggle Outline" => {
                let res = self.execute_palette_action("view: toggle outline");
                self.apply_action_status(res);
            }
            "Diff: Toggle Multi-File Diff" => {
                let res = self.execute_palette_action("view: toggle multi-file diff");
                self.apply_action_status(res);
            }
            "Panel: Terminal" => {
                let res = self.execute_palette_action("panel: terminal");
                self.apply_action_status(res);
            }
            "Panel: Problems" => {
                let res = self.execute_palette_action("panel: problems");
                self.apply_action_status(res);
            }
            "Panel: Output" => {
                let res = self.execute_palette_action("panel: output");
                self.apply_action_status(res);
            }
            "Panel: Debug Console" => {
                let res = self.execute_palette_action("panel: debug console");
                self.apply_action_status(res);
            }
            "Panel: Tasks" => {
                let res = self.execute_palette_action("panel: tasks");
                self.apply_action_status(res);
            }
            "Panel: Processes" => {
                let res = self.execute_palette_action("panel: processes");
                self.apply_action_status(res);
            }
            "Preview: Markdown Sync" => {
                let res = self.execute_palette_action("preview: markdown sync");
                self.apply_action_status(res);
            }
            "Preview: Visual PDF" => {
                let res = self.execute_palette_action("preview: visual pdf");
                self.apply_action_status(res);
            }
            "Preview: Media Carousel" => {
                let res = self.execute_palette_action("preview: media carousel");
                self.apply_action_status(res);
            }
            "Preview: Simple Browser" => {
                let res = self.execute_palette_action("preview: simple browser");
                self.apply_action_status(res);
            }
            "View: Toggle Centered Layout" => {
                let res = self.execute_palette_action("view: toggle centered layout");
                self.apply_action_status(res);
            }
            "Layout: Save Current Named Layout" => {
                let res = self.execute_palette_action("layout: save current");
                self.apply_action_status(res);
            }
            "Editor: Resolve Conflict (Ours)" => {
                let res = self.execute_palette_action("editor: resolve conflict ours");
                self.apply_action_status(res);
            }
            "Editor: Resolve Conflict (Theirs)" => {
                let res = self.execute_palette_action("editor: resolve conflict theirs");
                self.apply_action_status(res);
            }
            "Editor: Resolve Conflict (Both)" => {
                let res = self.execute_palette_action("editor: resolve conflict both");
                self.apply_action_status(res);
            }
            "LSP: Dismiss Popups" => {
                let res = self.execute_palette_action("lsp: dismiss popups");
                self.apply_action_status(res);
            }
            "Preview: PDF Next Page" => {
                let res = self.execute_palette_action("preview: pdf next page");
                self.apply_action_status(res);
            }
            "Preview: PDF Prev Page" => {
                let res = self.execute_palette_action("preview: pdf prev page");
                self.apply_action_status(res);
            }
            "Preview: PDF Zoom In" => {
                let res = self.execute_palette_action("preview: pdf zoom in");
                self.apply_action_status(res);
            }
            "Preview: PDF Zoom Out" => {
                let res = self.execute_palette_action("preview: pdf zoom out");
                self.apply_action_status(res);
            }
            "Preview: Next Media Item" => {
                let res = self.execute_palette_action("preview: media next");
                self.apply_action_status(res);
            }
            "Preview: Toggle Markdown Sync" => {
                let res = self.execute_palette_action("preview: toggle markdown sync");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Trust" => {
                let res = self.execute_palette_action("workspace: toggle trust");
                self.apply_action_status(res);
            }
            "Profile: Cycle Active Profile" => {
                let res = self.execute_palette_action("profile: cycle");
                self.apply_action_status(res);
            }
            "Editor: Pin / Unpin Active Tab" => {
                let res = self
                    .shell
                    .dispatch_ide_action(crate::ide::IdeAction::TogglePinActiveTab)
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Editor: Split Group Vertical" => {
                let res = self
                    .shell
                    .dispatch_ide_action(crate::ide::IdeAction::SplitGroup {
                        axis: srx_kit::SplitAxis::Vertical,
                    })
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Open Settings (Themes, Fonts, CVD)" => self.open_settings(),
            "Toggle Approval Capsule" => self.toggle_approval_capsule(),
            "Switch to ThreadFirst Mode" => {
                self.set_workspace_mode(WorkspaceMode::ThreadFirst);
            }
            "Switch to IdeFull Mode" => {
                self.set_workspace_mode(WorkspaceMode::IdeFull);
            }
            "Open Proposals" => self.select_tab(DesktopTab::Proposals),
            "Open Pairing Console" => self.open_settings_section(SettingsSection::Pairing),
            "Open Diagnostics & Report" => self.open_settings_section(SettingsSection::Diagnostics),
            "Open Report Composer" => self.open_settings_section(SettingsSection::Report),
            "Open Plugin Settings" => self.open_settings_section(SettingsSection::Plugins),
            "Open Keybindings & DX" => self.open_settings_section(SettingsSection::Keybindings),
            "Settings: Open Profiles & Trust" => {
                self.open_settings_section(SettingsSection::ProfilesTrust)
            }
            "Settings: Import VS Code Config" => {
                self.open_settings_section(SettingsSection::ImportVsCode)
            }
            "Settings: Toggle Modified Only" => {
                let on = self.toggle_settings_modified_only();
                self.status_message = format!(
                    "Settings filter: {}.",
                    if on { "modified only" } else { "all" }
                );
            }
            "Settings: Toggle Raw View" => {
                let on = self.toggle_settings_raw_view();
                self.status_message = format!("Settings view: {}.", if on { "raw" } else { "GUI" });
            }
            "Cycle Color Theme" => {
                self.cycle_theme();
            }
            "Toggle CVD-Safe Palette" => {
                self.toggle_cvd_safe();
            }
            "Set Morph Level" => {
                self.open_morph_popover();
            }
            "Quota: Open Popover" => {
                self.open_quota_popover();
            }
            "Morph Level: Auto" => {
                self.apply_morph_slider_change(true, 100, None);
            }
            "Morph Level: Flat (F2)" => {
                self.apply_morph_slider_change(false, 40, Some(srx_proto::FidelityProfile::Flat));
            }
            "Morph Level: Balanced (F3)" => {
                self.apply_morph_slider_change(
                    false,
                    60,
                    Some(srx_proto::FidelityProfile::Balanced),
                );
            }
            "Morph Level: Full (F4)" => {
                self.apply_morph_slider_change(
                    false,
                    srx_proto::FidelityProfile::Optical.default_level_pct(),
                    Some(srx_proto::FidelityProfile::Optical),
                );
            }
            "Sync Daemon State" => self.refresh_daemon(),
            "Editor: Undo" => {
                let res = self.execute_palette_action("editor: undo");
                self.apply_action_status(res);
            }
            "Editor: Redo" => {
                let res = self.execute_palette_action("editor: redo");
                self.apply_action_status(res);
            }
            "Editor: Toggle Fold" => {
                let res = self.execute_palette_action("editor: toggle fold");
                self.apply_action_status(res);
            }
            "Editor: Fold All" => {
                let res = self.execute_palette_action("editor: fold all");
                self.apply_action_status(res);
            }
            "Editor: Unfold All" => {
                let res = self.execute_palette_action("editor: unfold all");
                self.apply_action_status(res);
            }
            "Editor: Keymap Standard" => {
                let res = self.execute_palette_action("editor: keymap standard");
                self.apply_action_status(res);
            }
            "Editor: Keymap Sublime" => {
                let res = self.execute_palette_action("editor: keymap sublime");
                self.apply_action_status(res);
            }
            "Tools: Open File" => {
                let res = self.execute_palette_action("tools: open file");
                self.apply_action_status(res);
            }
            "Tools: Review" => {
                let res = self.execute_palette_action("tools: review");
                self.apply_action_status(res);
            }
            "Tools: Terminal" => {
                let res = self.execute_palette_action("tools: terminal");
                self.apply_action_status(res);
            }
            "Tools: Browser" => {
                let res = self.execute_palette_action("tools: browser");
                self.apply_action_status(res);
            }
            "Tools: Media" => {
                let res = self.execute_palette_action("tools: media");
                self.apply_action_status(res);
            }
            "Tools: Plugins" => {
                let res = self.execute_palette_action("tools: plugins");
                self.apply_action_status(res);
            }
            "Tools: Background Tasks" => {
                let res = self.execute_palette_action("tools: background tasks");
                self.apply_action_status(res);
            }
            "Editor: Keymap Vim" => {
                let res = self.execute_palette_action("editor: keymap vim");
                self.apply_action_status(res);
            }
            "Editor: Keymap Helix" => {
                let res = self.execute_palette_action("editor: keymap helix");
                self.apply_action_status(res);
            }
            "View: Toggle Distraction-Free Mode" => {
                let res = self.execute_palette_action("view: toggle distraction-free");
                self.apply_action_status(res);
            }
            "Editor: Toggle Bookmark" => {
                let res = self.execute_palette_action("editor: toggle bookmark");
                self.apply_action_status(res);
            }
            "Editor: Next Bookmark" => {
                let res = self.execute_palette_action("editor: next bookmark");
                self.apply_action_status(res);
            }
            "Editor: Previous Bookmark" => {
                let res = self.execute_palette_action("editor: prev bookmark");
                self.apply_action_status(res);
            }
            "Editor: Clear Bookmarks" => {
                let res = self.execute_palette_action("editor: clear bookmarks");
                self.apply_action_status(res);
            }
            "Editor: Soft Undo" => {
                let res = self.execute_palette_action("editor: soft undo");
                self.apply_action_status(res);
            }
            "Editor: Soft Redo" => {
                let res = self.execute_palette_action("editor: soft redo");
                self.apply_action_status(res);
            }
            "Editor: Toggle Macro Recording" => {
                let res = self.execute_palette_action("editor: record macro");
                self.apply_action_status(res);
            }
            "Editor: Play Last Macro" => {
                let res = self.execute_palette_action("editor: play macro");
                self.apply_action_status(res);
            }
            "Workspace: Split Pane Right" => {
                let res = self.execute_palette_action("workspace: split right");
                self.apply_action_status(res);
            }
            "Workspace: Split Pane Down" => {
                let res = self.execute_palette_action("workspace: split down");
                self.apply_action_status(res);
            }
            "Workspace: Close Pane" => {
                let res = self.execute_palette_action("workspace: close pane");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Zoom" => {
                let res = self.execute_palette_action("workspace: toggle zoom");
                self.apply_action_status(res);
            }
            "Workspace: Grow Left Rail" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Rail, 32.0);
            }
            "Workspace: Shrink Left Rail" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Rail, -32.0);
            }
            "Workspace: Grow Right Inspector" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Inspector, 32.0);
            }
            "Workspace: Shrink Right Inspector" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Inspector, -32.0);
            }
            "Workspace: Reset All Pane Splits" => {
                self.reset_all_splits();
            }
            "Editor: Next Tab" => {
                let res = self.execute_palette_action("editor: next tab");
                self.apply_action_status(res);
            }
            "Editor: Previous Tab" => {
                let res = self.execute_palette_action("editor: prev tab");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Bottom Dock" => {
                let res = self.execute_palette_action("workspace: toggle bottom dock");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Outline" => {
                let res = self.execute_palette_action("workspace: toggle outline");
                self.apply_action_status(res);
            }
            "Agent: Cycle Profile (Write/Ask/Minimal)" => {
                let res = self.execute_palette_action("agent: cycle profile");
                self.apply_action_status(res);
            }
            "Edit Prediction: Accept Full" => {
                let res = self.execute_palette_action("prediction: accept full");
                self.apply_action_status(res);
            }
            "Edit Prediction: Dismiss" => {
                let res = self.execute_palette_action("prediction: dismiss");
                self.apply_action_status(res);
            }
            "Debug: Step Over" => {
                let res = self.execute_palette_action("debug: step over");
                self.apply_action_status(res);
            }
            "Debug: Toggle Breakpoint" => {
                let res = self.execute_palette_action("debug: toggle breakpoint");
                self.apply_action_status(res);
            }
            "REPL: Run Active Cell" => {
                let res = self.execute_palette_action("repl: run cell");
                self.apply_action_status(res);
            }
            "Remote: List Sessions" => {
                let res = self.execute_palette_action("remote: list");
                self.apply_action_status(res);
            }
            "Extensions: Manage WASI Plugins" => {
                let res = self.execute_palette_action("extensions: manage");
                self.apply_action_status(res);
            }
            "Collab: Follow / Unfollow Peer" => {
                let res = self.execute_palette_action("collab: toggle follow");
                self.apply_action_status(res);
            }
            "Collab: Toggle Call Mute" => {
                let res = self.execute_palette_action("collab: toggle mute");
                self.apply_action_status(res);
            }
            "Collab: Toggle Call Deafen" => {
                let res = self.execute_palette_action("collab: toggle deafen");
                self.apply_action_status(res);
            }
            "Collab: Join Room" => {
                let res = self.execute_palette_action("collab: join room");
                self.apply_action_status(res);
            }
            "Collab: Leave Room" => {
                let res = self.execute_palette_action("collab: leave room");
                self.apply_action_status(res);
            }
            "Collab: Sync Peer Cursors" => {
                let res = self.execute_palette_action("collab: sync cursors");
                self.apply_action_status(res);
            }
            "OpenCode: Toggle Steer / Queue" => {
                self.oc.delivery_mode = match self.oc.delivery_mode {
                    srx_proto::InboxDeliveryMode::Steer => srx_proto::InboxDeliveryMode::Queue,
                    srx_proto::InboxDeliveryMode::Queue => srx_proto::InboxDeliveryMode::Steer,
                };
                self.oc_persist_opencode_settings();
                self.status_message = format!("Delivery mode: {:?}.", self.oc.delivery_mode);
            }
            "OpenCode: Toggle Diff Unified / Split" => {
                self.oc.settings.diff_mode = self.oc.settings.diff_mode.toggle();
                self.oc_persist_opencode_settings();
                self.status_message = format!("Diff mode: {}.", self.oc.settings.diff_mode.label());
            }
            "OpenCode: Toggle Thinking Blocks" => {
                self.oc.show_thinking = !self.oc.show_thinking;
                self.oc_persist_opencode_settings();
                self.status_message = format!("Thinking blocks: {}.", self.oc.show_thinking);
            }
            "OpenCode: Cycle Reasoning Effort" => {
                self.oc.settings.reasoning_effort = self.oc.settings.reasoning_effort.cycle();
                self.status_message = format!(
                    "Reasoning effort: {}.",
                    self.oc.settings.reasoning_effort.label()
                );
            }
            "OpenCode: Cycle Agent Mode" => {
                self.oc_cycle_agent_mode();
            }
            "OpenCode: Stage / Clear Revert" => {
                self.oc.revert_staged = !self.oc.revert_staged;
                self.status_message = if self.oc.revert_staged {
                    "Shadow-Git revert staged.".to_owned()
                } else {
                    "Staged revert cleared.".to_owned()
                };
            }
            "OpenCode: Next DX Tip" => {
                self.status_message = self.oc.next_dx_tip().to_owned();
            }
            "OpenCode: New Chat Session" => {
                self.oc_create_session();
            }
            "OpenCode: Fork Active Session" => {
                self.oc_fork_session();
            }
            "OpenCode: Compact Session (20% Buffer)" => {
                self.oc_compact();
            }
            "OpenCode: Interrupt Active Turn" => {
                self.oc_interrupt();
            }
            "OpenCode: Export Sanitized Snapshot" => {
                self.oc_export_session();
            }
            "OpenCode: Move Session to Repo" => {
                self.oc_move_session("repo-alt".to_owned());
            }
            "OpenCode: Archive Active Session" => {
                self.oc_archive_session();
            }
            "OpenCode: Generate Mobile Pair QR" => {
                self.oc_create_pair_qr();
            }
            "OpenCode: Sync srxd State" => {
                self.oc_refresh_all();
            }
            "OpenCode Settings: Providers" => {
                self.oc.settings.active_page =
                    crate::opencode_desk::OpenCodeSettingsPage::Providers;
                self.select_tab(DesktopTab::Settings);
            }
            "OpenCode Settings: Models" => {
                self.oc.settings.active_page = crate::opencode_desk::OpenCodeSettingsPage::Models;
                self.select_tab(DesktopTab::Settings);
            }
            "OpenCode Settings: Permissions" => {
                self.oc.settings.active_page =
                    crate::opencode_desk::OpenCodeSettingsPage::Permissions;
                self.select_tab(DesktopTab::Settings);
            }
            "OpenCode Settings: Servers" => {
                self.oc.settings.active_page = crate::opencode_desk::OpenCodeSettingsPage::Servers;
                self.select_tab(DesktopTab::Settings);
            }
            "OpenCode Settings: Secrets" => {
                self.oc.settings.active_page = crate::opencode_desk::OpenCodeSettingsPage::Secrets;
                self.select_tab(DesktopTab::Settings);
            }
            "OpenCode Settings: About" => {
                self.oc.settings.active_page = crate::opencode_desk::OpenCodeSettingsPage::About;
                self.select_tab(DesktopTab::Settings);
            }
            "Thread Hub: New Thread" => {
                let provider = self.ag.settings_model.default_thread_provider.clone();
                let res = self
                    .create_t3_thread(
                        format!("Thread {}", self.ag.threads.len() + 1),
                        provider,
                        "default".to_owned(),
                    )
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Cycle Provider / Model" => {
                let res = self.cycle_active_thread_provider().map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Save Turn Checkpoint" => {
                let res = self
                    .checkpoint_active_thread("manual checkpoint".to_owned())
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Revert Latest Checkpoint" => {
                let res = self.revert_latest_thread_checkpoint().map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Handoff to Next Provider" => {
                let next = self.next_t3_provider().to_owned();
                let res = self.handoff_active_thread(next).map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Archive Active Thread" => {
                let res = self.archive_active_thread().map(|_| ());
                self.apply_action_status(res);
            }
            "Worktree: Commit Staged Changes" => {
                let res = self
                    .commit_selected_worktree("feat: checkpoint worktree changes".to_owned())
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Worktree: Push Branch (Policy-Gated)" => {
                let res = self.push_selected_worktree("origin".to_owned()).map(|_| ());
                self.apply_action_status(res);
            }
            "Worktree: Draft Pull Request" => {
                let res = self.draft_selected_worktree_pr().map(|_| ());
                self.apply_action_status(res);
            }
            "Pairing: Approve Pending Device" => {
                let pending_id = self
                    .shell
                    .live_state()
                    .paired_devices
                    .iter()
                    .find(|d| !d.revoked && !d.approved)
                    .map(|d| d.id.clone());
                if let Some(dev_id) = pending_id {
                    let res = self.approve_pair(dev_id).map(|_| ());
                    self.apply_action_status(res);
                } else {
                    self.open_settings_section(SettingsSection::Pairing);
                    self.status_message = "No devices awaiting approval.".to_owned();
                }
            }
            "Zed: Toggle Relative Line Numbers" => {
                let res = self.execute_palette_action("zed: toggle relative line numbers");
                self.apply_action_status(res);
            }
            "Zed: Toggle Inline Blame" => {
                let res = self.execute_palette_action("zed: toggle inline blame");
                self.apply_action_status(res);
            }
            "Zed: Toggle Layout (IDE / Thread)" | "Zed: Toggle Layout (Classic / Delta)" => {
                let res = self.execute_palette_action("zed: toggle layout style");
                self.apply_action_status(res);
            }
            "Zed: Cycle Base Keymap" => {
                let res = self.execute_palette_action("zed: cycle base keymap");
                self.apply_action_status(res);
            }
            "Zed: Cycle Theme Mode" => {
                let res = self.execute_palette_action("zed: cycle theme mode");
                self.apply_action_status(res);
            }
            "Zed: Import Workspace Config (.zed)" => {
                let res = self.execute_palette_action("zed: import workspace config");
                self.apply_action_status(res);
            }
            "Task: Spawn" => {
                let res = self.execute_palette_action("task: spawn");
                self.apply_action_status(res);
            }
            "Task: Rerun Last" => {
                let res = self.execute_palette_action("task: rerun");
                self.apply_action_status(res);
            }
            "Debugger: Start (F4)" => {
                let res = self.execute_palette_action("debugger: start");
                self.apply_action_status(res);
            }
            "Editor: Insert Snippet" => {
                let res = self.execute_palette_action("editor: insert snippet");
                self.apply_action_status(res);
            }
            "Editor: Inline Assistant Accept" => {
                let res = self.execute_palette_action("editor: inline assistant accept");
                self.apply_action_status(res);
            }
            "Editor: Inline Assistant Reject" => {
                let res = self.execute_palette_action("editor: inline assistant reject");
                self.apply_action_status(res);
            }
            "Edit Prediction: Accept Next Word" => {
                let res = self.execute_palette_action("prediction: accept next word");
                self.apply_action_status(res);
            }
            "Delta: Fork Virtual Worktree" => {
                let res = self.execute_palette_action("delta: fork worktree");
                self.apply_action_status(res);
            }
            "Delta: Switch Virtual Worktree" => {
                let res = self.execute_palette_action("delta: switch worktree");
                self.apply_action_status(res);
            }
            "Delta: Rewind Virtual Worktree" => {
                let res = self.execute_palette_action("delta: rewind worktree");
                self.apply_action_status(res);
            }
            "Delta: Inspect Agent Blame" => {
                let res = self.execute_palette_action("delta: inspect blame");
                self.apply_action_status(res);
            }
            "Delta: Add Review Comment" => {
                let res = self.execute_palette_action("delta: add comment");
                self.apply_action_status(res);
            }
            "Delta: Share Self-Hosted Thread Link" => {
                let res = self.execute_palette_action("delta: share thread link");
                self.apply_action_status(res);
            }
            "Delta: Toggle Embedded Preview" => {
                let res = self.execute_palette_action("delta: toggle preview");
                self.apply_action_status(res);
            }
            _ => {}
        }
    }

    /// Executes a Zed-style palette action identifier on the active workbench state.
    pub fn execute_palette_action(&mut self, action_id: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        match action_id {
            "editor: undo" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let changed = doc.undo(kiosk)?;
                    self.status_message = if changed {
                        "Undid last edit.".to_owned()
                    } else {
                        "Nothing to undo.".to_owned()
                    };
                }
                self.refresh_active_code_lenses();
            }
            "editor: redo" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let changed = doc.redo(kiosk)?;
                    self.status_message = if changed {
                        "Redid edit.".to_owned()
                    } else {
                        "Nothing to redo.".to_owned()
                    };
                }
                self.refresh_active_code_lenses();
            }
            "editor: toggle fold" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let _ = doc.toggle_fold_at_cursor();
                    self.status_message = "Toggled code fold.".to_owned();
                }
            }
            "editor: fold all" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.fold_all();
                    self.status_message = "Folded all blocks.".to_owned();
                }
            }
            "editor: unfold all" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.unfold_all();
                    self.status_message = "Unfolded all blocks.".to_owned();
                }
            }
            "editor: keymap standard" => {
                self.keymap_preset = srx_kit::KeymapPreset::Cua;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.set_keymap_mode(KeymapMode::Cua);
                }
                self.status_message = "Keymap set to Standard (CUA).".to_owned();
            }
            "editor: keymap sublime" => {
                self.set_keymap_preset(srx_kit::KeymapPreset::Sublime);
            }
            "tools: open file" => {
                self.open_tool(srx_kit::ToolId::OpenFile)?;
            }
            "tools: review" => {
                self.open_tool(srx_kit::ToolId::Review)?;
            }
            "tools: terminal" => {
                self.open_tool(srx_kit::ToolId::Terminal)?;
            }
            "tools: browser" => {
                self.open_tool(srx_kit::ToolId::Browser)?;
            }
            "tools: media" => {
                self.open_tool(srx_kit::ToolId::Media)?;
            }
            "tools: plugins" => {
                self.open_tool(srx_kit::ToolId::Plugins)?;
            }
            "tools: background tasks" => {
                self.open_tool(srx_kit::ToolId::BackgroundTasks)?;
            }
            "view: toggle distraction-free" => {
                let _ = self.toggle_distraction_free()?;
            }
            "editor: toggle bookmark" => {
                let _ = self.toggle_bookmark()?;
            }
            "editor: next bookmark" => {
                let _ = self.next_bookmark()?;
            }
            "editor: prev bookmark" => {
                let _ = self.prev_bookmark()?;
            }
            "editor: clear bookmarks" => {
                self.clear_bookmarks()?;
            }
            "editor: soft undo" => {
                let _ = self.soft_undo()?;
            }
            "editor: soft redo" => {
                let _ = self.soft_redo()?;
            }
            "editor: record macro" => {
                let _ = self.toggle_macro_recording()?;
            }
            "editor: play macro" => {
                let _ = self.play_last_macro()?;
            }
            "editor: keymap vim" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.set_keymap_mode(KeymapMode::Vim);
                }
                self.status_message = "Keymap set to Vim.".to_owned();
            }
            "editor: keymap helix" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.set_keymap_mode(KeymapMode::Helix);
                }
                self.status_message = "Keymap set to Helix.".to_owned();
            }
            "workspace: split right" => {
                let _ = self
                    .workspace
                    .splits
                    .split_pane(srx_kit::PaneSplitAxis::Horizontal);
                self.status_message = format!(
                    "Split right ({} panes).",
                    self.workspace.splits.root.pane_count()
                );
            }
            "workspace: split down" => {
                let _ = self
                    .workspace
                    .splits
                    .split_pane(srx_kit::PaneSplitAxis::Vertical);
                self.status_message = format!(
                    "Split down ({} panes).",
                    self.workspace.splits.root.pane_count()
                );
            }
            "workspace: close pane" => {
                let id = self.workspace.splits.focused_pane_id;
                let _ = self.workspace.splits.close_pane(id);
                self.status_message = format!(
                    "Closed pane ({} panes).",
                    self.workspace.splits.root.pane_count()
                );
            }
            "workspace: toggle zoom" => {
                let zoomed = self.workspace.splits.toggle_zoom().is_some();
                self.status_message = if zoomed {
                    "Zoomed focused pane.".to_owned()
                } else {
                    "Restored pane layout.".to_owned()
                };
            }
            "editor: next tab" => {
                let next_rel = self.workspace.splits.focused_pane_mut().and_then(|p| {
                    p.next_tab();
                    p.active().map(|t| t.rel_path.clone())
                });
                if let Some(rel) = next_rel {
                    let _ = self.open_workspace_file(&rel);
                } else if !self.open_tabs.is_empty() {
                    let cur = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| self.open_tabs.iter().position(|t| t == &d.rel_path))
                        .unwrap_or(0);
                    let next = self.open_tabs[(cur + 1) % self.open_tabs.len()].clone();
                    let _ = self.open_workspace_file(&next);
                }
            }
            "editor: prev tab" => {
                let prev_rel = self.workspace.splits.focused_pane_mut().and_then(|p| {
                    p.prev_tab();
                    p.active().map(|t| t.rel_path.clone())
                });
                if let Some(rel) = prev_rel {
                    let _ = self.open_workspace_file(&rel);
                } else if !self.open_tabs.is_empty() {
                    let cur = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| self.open_tabs.iter().position(|t| t == &d.rel_path))
                        .unwrap_or(0);
                    let prev = self.open_tabs
                        [(cur + self.open_tabs.len() - 1) % self.open_tabs.len()]
                    .clone();
                    let _ = self.open_workspace_file(&prev);
                }
            }
            "workspace: toggle bottom dock" => {
                self.workspace.splits.toggle_dock(
                    srx_kit::DockSide::Bottom,
                    Some(srx_kit::DockPanelKind::Diagnostics),
                );
                self.status_message = "Toggled bottom dock.".to_owned();
            }
            "workspace: toggle outline" => {
                self.workspace.splits.toggle_dock(
                    srx_kit::DockSide::Right,
                    Some(srx_kit::DockPanelKind::Outline),
                );
                self.status_message = "Toggled outline dock.".to_owned();
            }
            "agent: cycle profile" => {
                let next = self.zed_agent.cycle_profile(kiosk)?;
                self.status_message = format!("Agent Panel profile: {}.", next.label());
            }
            "prediction: accept full" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if self.zed_prediction.active().is_some() {
                    let applied_meta = if let Some(doc) = self.workspace.active_doc.as_mut() {
                        if let Some(applied) =
                            self.zed_prediction.accept_full(&mut doc.buffer, kiosk)?
                        {
                            doc.dirty = true;
                            doc.refresh_derived();
                            let _ = self.zed_collab.on_local_edit();
                            Some((doc.rel_path.clone(), doc.cursor_line + 1, applied.len()))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some((path, line_no, n)) = applied_meta {
                        let author = UiDeltaAuthor::Agent {
                            model: "edit-prediction".to_owned(),
                            profile: self.zed_agent.profile.label().to_ascii_lowercase(),
                            acp_source: None,
                        };
                        let _ = self.zed_delta.record_edit_op(
                            author.clone(),
                            &path,
                            line_no,
                            line_no,
                            0,
                            "Accepted edit prediction",
                            kiosk,
                        );
                        self.sync_delta_record_op(
                            &author,
                            &path,
                            line_no,
                            line_no,
                            0,
                            "Accepted edit prediction",
                        );
                        self.workspace.sync_active_doc_into_map();
                        self.refresh_active_code_lenses();
                        self.status_message = format!("Accepted edit prediction ({n} B).");
                    }
                } else {
                    self.ide_accept_tab_full();
                }
            }
            "prediction: dismiss" => {
                self.zed_prediction.dismiss();
                self.ag.ide_completion.dismiss();
                self.status_message = "Edit prediction dismissed.".to_owned();
            }
            "debug: step over" => {
                self.zed_dap.step(DapStepAction::StepOver, kiosk)?;
                self.status_message = "DAP step over requested (paused).".to_owned();
            }
            "debug: toggle breakpoint" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel_path, line_1based)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|doc| (doc.rel_path.clone(), doc.cursor_line.saturating_add(1)))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let enabled = self.toggle_breakpoint_at_line(&rel_path, line_1based)?;
                let line_u32 = u32::try_from(line_1based).unwrap_or(u32::MAX);
                if let Some(bp) = self
                    .shell
                    .subsystems_mut()
                    .debug
                    .breakpoints
                    .iter_mut()
                    .find(|bp| bp.path == rel_path && bp.line == line_u32)
                {
                    bp.enabled = enabled;
                } else {
                    let _ = self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::DebugAddBreakpoint {
                            path: rel_path,
                            line: line_u32,
                            kind: crate::subsystems::BreakpointKind::Line,
                        },
                    );
                }
            }
            "repl: run cell" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let code = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|doc| {
                        doc.buffer
                            .line_utf8(doc.cursor_line as u64)
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                let cell_id = self.zed_repl.queue_cell(code, "queued", kiosk)?;
                self.status_message = format!("Queued REPL cell #{cell_id}.");
            }
            "remote: list" => {
                let total = self.zed_remote.sessions().len();
                let connected = self
                    .zed_remote
                    .sessions()
                    .iter()
                    .filter(|s| s.connected)
                    .count();
                self.inspector_open = true;
                self.inspector_tab = InspectorTab::Agents;
                self.status_message = format!(
                    "Remote sessions: {connected}/{total} connected (SSH, WSL 2 vsock, DevContainer)."
                );
            }
            "extensions: manage" => {
                self.select_tab(DesktopTab::Plugins);
                self.status_message = "Opened signed WASI 0.3 extensions view.".to_owned();
            }
            "collab: toggle follow" => {
                if self.zed_collab.following_peer.is_some() {
                    self.zed_collab.unfollow();
                    if let Some(dir) = self.shell.daemon_state_dir() {
                        let _ = self.dispatch_bg_ipc(move || {
                            let _ = DesktopDaemonClient::new(dir).collab_follow(
                                &srx_proto::CollabFollowReq {
                                    target_node_id: None,
                                },
                            );
                            Box::new(|_| {})
                        });
                    }
                    self.status_message = "Unfollowed P2P peer.".to_owned();
                } else if let Some(peer_id) = self.zed_collab.peers().keys().next().cloned() {
                    self.zed_collab.follow_peer(&peer_id)?;
                    if let Some((doc, line, _col)) = self.zed_collab.synced_cursor() {
                        self.status_message =
                            format!("Following P2P peer {peer_id} ({doc}:{line}).");
                    } else {
                        self.status_message = format!("Following P2P peer {peer_id}.");
                    }
                } else {
                    self.status_message = "No remote P2P peers available to follow.".to_owned();
                }
            }
            "collab: toggle mute" => {
                let muted = self.zed_collab.toggle_mute(kiosk)?;
                if self.zed_collab.in_call
                    && let Some(dir) = self.shell.daemon_state_dir()
                {
                    let room_id = self.zed_delta.active_worktree_id.clone();
                    let deafened = self.zed_collab.local_deafened;
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = DesktopDaemonClient::new(dir).collab_voice_state(
                            &srx_proto::CollabVoiceStateReq {
                                room_id,
                                muted,
                                deafened,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = if muted {
                    "P2P call muted.".to_owned()
                } else {
                    "P2P call unmuted.".to_owned()
                };
            }
            "collab: join room" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(raw_relay) = self.zed_collab.relay_url.clone() else {
                    return Err(SurfaceError::Platform(
                        "configure a self-hosted relay URL before joining a room".to_owned(),
                    ));
                };
                let validated = srx_policy::validate_relay_authority(raw_relay.trim())
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let thread_id = self.zed_delta.active_worktree_id.clone();
                    let canonical_url = validated.canonical_url;
                    self.status_message = "Joining collaboration room...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let result =
                            DesktopDaemonClient::new(dir).collab_join(&srx_proto::CollabJoinReq {
                                thread_id,
                                relay_url: Some(canonical_url.clone()),
                                egress: srx_proto::EgressTier::InternetRelay,
                                plane: srx_proto::SocketPlane::Client,
                                proto_version: srx_proto::ProtoVersion::CURRENT,
                            });
                        Box::new(move |view| match result {
                            Ok(_) => {
                                view.zed_collab.relay_url = Some(canonical_url);
                                view.zed_collab.in_call = true;
                                view.status_message = "Joined collaboration room.".to_owned();
                            }
                            Err(e) => {
                                view.status_message = format!("Join room failed: {e}");
                            }
                        })
                    });
                } else {
                    self.zed_collab.relay_url = Some(validated.canonical_url);
                    self.zed_collab.in_call = true;
                    self.status_message = "Joined collaboration room.".to_owned();
                }
            }
            "collab: toggle deafen" => {
                let deafened = self.zed_collab.toggle_deafen(kiosk)?;
                if self.zed_collab.in_call
                    && let Some(dir) = self.shell.daemon_state_dir()
                {
                    let _ = DesktopDaemonClient::new(dir).collab_voice_state(
                        &srx_proto::CollabVoiceStateReq {
                            room_id: self.zed_delta.active_worktree_id.clone(),
                            muted: self.zed_collab.local_muted,
                            deafened,
                        },
                    );
                }
                self.status_message = if deafened {
                    "P2P call deafened (muted).".to_owned()
                } else {
                    "P2P call undeafened.".to_owned()
                };
            }
            "collab: sync cursors" => {
                let count = self.sync_collab_peer_cursors()?;
                self.status_message = format!("Synced {count} remote peer cursor(s).");
            }
            "collab: leave room" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let room_id = self.zed_delta.active_worktree_id.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = DesktopDaemonClient::new(dir)
                            .collab_leave(&srx_proto::CollabLeaveReq { room_id });
                        Box::new(|_| {})
                    });
                }
                self.zed_collab.in_call = false;
                self.zed_collab.local_muted = false;
                self.zed_collab.local_deafened = false;
                self.zed_collab.following_peer = None;
                self.zed_collab.relay_url = None;
                self.status_message = "Left collaboration room.".to_owned();
            }
            "view: toggle minimap" => {
                self.minimap_visible = !self.minimap_visible;
                self.status_message = format!(
                    "Minimap {}.",
                    if self.minimap_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle breadcrumbs" => {
                self.breadcrumbs_visible = !self.breadcrumbs_visible;
                self.status_message = format!(
                    "Breadcrumbs {}.",
                    if self.breadcrumbs_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle sticky scroll" => {
                self.sticky_scroll_visible = !self.sticky_scroll_visible;
                self.status_message = format!(
                    "Sticky scroll {}.",
                    if self.sticky_scroll_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle outline" => {
                self.outline_visible = !self.outline_visible;
                self.status_message = format!(
                    "Outline {}.",
                    if self.outline_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle multi-file diff" => {
                self.shell
                    .dispatch_ide_action(crate::ide::IdeAction::ToggleMultiDiff)?;
                self.multi_diff_visible = !self.multi_diff_visible;
                self.status_message = format!(
                    "Multi-file diff {}.",
                    if self.multi_diff_visible {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
            }
            "panel: terminal" => {
                self.bottom_drawer_tab = BottomDrawerTab::Terminal;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Terminal.".to_owned();
            }
            "panel: problems" => {
                self.bottom_drawer_tab = BottomDrawerTab::Problems;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Problems.".to_owned();
            }
            "panel: output" => {
                self.bottom_drawer_tab = BottomDrawerTab::Output;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Output.".to_owned();
            }
            "panel: debug console" => {
                self.bottom_drawer_tab = BottomDrawerTab::DebugConsole;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Debug Console.".to_owned();
            }
            "panel: tasks" => {
                self.bottom_drawer_tab = BottomDrawerTab::Tasks;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Tasks.".to_owned();
            }
            "panel: processes" => {
                self.bottom_drawer_tab = BottomDrawerTab::Processes;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Processes.".to_owned();
            }
            "preview: markdown sync" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Markdown,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Markdown;
                self.status_message = "Preview mode: Markdown Sync.".to_owned();
            }
            "preview: visual pdf" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Pdf,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Pdf;
                self.status_message = "Preview mode: Visual PDF.".to_owned();
            }
            "preview: media carousel" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Media,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
                self.status_message = "Preview mode: Media Carousel.".to_owned();
            }
            "preview: simple browser" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Browser,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Browser;
                self.status_message = "Preview mode: Simple Browser.".to_owned();
            }
            "workspace: toggle trust" => {
                let next = !self.shell.subsystems().workspace_trust.trusted;
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::WorkspaceSetTrusted(next),
                )?;
                self.status_message = if next {
                    "Workspace marked Trusted.".to_owned()
                } else {
                    "Workspace switched to Restricted Mode.".to_owned()
                };
            }
            "profile: cycle" => {
                let trust = &self.shell.subsystems().workspace_trust;
                let idx = trust
                    .profiles
                    .iter()
                    .position(|p| p == &trust.active_profile)
                    .unwrap_or(0);
                let next = trust
                    .profiles
                    .get((idx + 1) % trust.profiles.len().max(1))
                    .cloned()
                    .unwrap_or_else(|| "Default".to_owned());
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::ProfileSwitch(next.clone()),
                )?;
                self.status_message = format!("Active profile: {next}.");
            }
            "zed: toggle relative line numbers" => {
                let on = self.zed_delta.toggle_relative_line_numbers(kiosk)?;
                self.status_message = if on {
                    "Relative line numbers enabled.".to_owned()
                } else {
                    "Relative line numbers disabled.".to_owned()
                };
            }
            "zed: toggle inline blame" => {
                let on = self.zed_delta.toggle_inline_blame();
                self.status_message = if on {
                    "Inline Agent Blame enabled.".to_owned()
                } else {
                    "Inline Agent Blame disabled.".to_owned()
                };
            }
            "zed: toggle layout style" => {
                let style = self.zed_delta.toggle_layout_style();
                let mode = match style {
                    srx_kit::ZedLayoutStyle::Classic => WorkspaceMode::IdeFull,
                    srx_kit::ZedLayoutStyle::AgenticDelta => WorkspaceMode::ThreadFirst,
                };
                self.set_workspace_mode(mode);
                self.status_message = format!("Layout style: {}.", style.label());
            }
            "zed: cycle base keymap" => {
                let km = self.zed_delta.cycle_base_keymap(kiosk)?;
                self.status_message = format!("Base keymap: {}.", km.label());
            }
            "zed: cycle theme mode" => {
                let mode = self.zed_delta.cycle_theme_mode();
                self.status_message = format!("Theme mode: {}.", mode.label());
            }
            "zed: import workspace config" => {
                let Some(root) = self.workspace.root.clone() else {
                    return Err(SurfaceError::Platform(
                        "no workspace directory configured".to_owned(),
                    ));
                };
                let count = self.zed_delta.load_workspace_zed_configs(&root);
                self.status_message = format!("Loaded {count} passive .zed config file(s).");
            }
            "task: spawn" => {
                let label = self.zed_delta.spawn_task(None, kiosk)?;
                self.status_message = format!("Spawned Zed task: {label}.");
            }
            "task: rerun" => {
                let label = self.zed_delta.rerun_last_task(kiosk)?;
                self.status_message = format!("Reran Zed task: {label}.");
            }
            "debugger: start" => {
                let label = self.zed_delta.start_debug_config(None, kiosk)?;
                self.zed_dap.active = true;
                self.zed_dap.paused = false;
                self.status_message = format!("Started debugger target: {label}.");
            }
            "editor: insert snippet" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let body = self
                    .zed_delta
                    .snippets
                    .entries()
                    .first()
                    .map(|e| e.body.clone())
                    .ok_or_else(|| SurfaceError::Platform("no snippets loaded".to_owned()))?;
                let expanded = srx_editor::parse_and_expand_snippet(&body);
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                doc.insert_text_at_cursor(&expanded.text, kiosk)?;
                let rel = doc.rel_path.clone();
                let ln = doc.cursor_line + 1;
                let line_delta = expanded.text.matches('\n').count() as isize;
                let author = UiDeltaAuthor::Human("local-user".to_owned());
                let _ = self.zed_delta.record_edit_op(
                    author.clone(),
                    &rel,
                    ln,
                    ln,
                    line_delta,
                    "Inserted snippet",
                    kiosk,
                );
                self.sync_delta_record_op(&author, &rel, ln, ln, line_delta, "Inserted snippet");
                self.workspace.sync_active_doc_into_map();
                self.refresh_active_code_lenses();
                self.status_message = format!("Inserted snippet ({} B).", expanded.text.len());
            }
            "editor: inline assistant accept" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                self.zed_inline.accept(&mut doc.buffer, kiosk)?;
                doc.dirty = true;
                doc.refresh_derived();
                let rel = doc.rel_path.clone();
                let ln = doc.cursor_line + 1;
                let author = UiDeltaAuthor::Agent {
                    model: "inline-assistant".to_owned(),
                    profile: self.zed_agent.profile.label().to_ascii_lowercase(),
                    acp_source: None,
                };
                let _ = self.zed_delta.record_edit_op(
                    author.clone(),
                    &rel,
                    ln,
                    ln,
                    0,
                    "Accepted Inline Assistant transform",
                    kiosk,
                );
                self.sync_delta_record_op(
                    &author,
                    &rel,
                    ln,
                    ln,
                    0,
                    "Accepted Inline Assistant transform",
                );
                self.workspace.sync_active_doc_into_map();
                self.refresh_active_code_lenses();
                self.status_message = "Accepted Inline Assistant draft.".to_owned();
            }
            "editor: inline assistant reject" => {
                self.zed_inline.reject();
                self.status_message = "Rejected Inline Assistant draft.".to_owned();
            }
            "prediction: accept next word" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(chunk) = self
                    .zed_prediction
                    .accept_next_word(&mut doc.buffer, kiosk)?
                {
                    doc.dirty = true;
                    doc.refresh_derived();
                    let rel = doc.rel_path.clone();
                    let ln = doc.cursor_line + 1;
                    let _ = self.zed_collab.on_local_edit();
                    let author = UiDeltaAuthor::Agent {
                        model: "edit-prediction".to_owned(),
                        profile: self.zed_agent.profile.label().to_ascii_lowercase(),
                        acp_source: None,
                    };
                    let _ = self.zed_delta.record_edit_op(
                        author.clone(),
                        &rel,
                        ln,
                        ln,
                        0,
                        "Accepted Edit Prediction word",
                        kiosk,
                    );
                    self.sync_delta_record_op(
                        &author,
                        &rel,
                        ln,
                        ln,
                        0,
                        "Accepted Edit Prediction word",
                    );
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.status_message = format!("Accepted prediction word: {chunk}");
                } else {
                    self.status_message = "No active edit prediction word.".to_owned();
                }
            }
            "delta: fork worktree" => {
                let id = self.zed_delta.fork_virtual_worktree("branch-alt", kiosk)?;
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let from_op_id = self
                        .zed_delta
                        .worktrees()
                        .get(&id)
                        .map_or(0, |wt| wt.base_op_id);
                    let thread_id = self.zed_delta.active_thread_id.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_fork_worktree(
                            &srx_proto::DeltaForkReq {
                                name: "branch-alt".to_owned(),
                                from_op_id,
                                thread_id,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!("Forked virtual worktree {id}.");
            }
            "delta: switch worktree" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let ids: Vec<String> = self.zed_delta.worktrees().keys().cloned().collect();
                if ids.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no virtual worktrees available".to_owned(),
                    ));
                }
                let cur_idx = ids
                    .iter()
                    .position(|id| id == &self.zed_delta.active_worktree_id)
                    .unwrap_or(0);
                let next_id = ids[(cur_idx + 1) % ids.len()].clone();
                self.zed_delta.switch_virtual_worktree(&next_id, kiosk)?;
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let worktree_id = next_id.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd)
                            .delta_switch_worktree(&srx_proto::DeltaSwitchReq { worktree_id });
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!("Switched virtual worktree to {next_id}.");
            }
            "delta: rewind worktree" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let cur_head = self
                    .zed_delta
                    .worktrees()
                    .get(&self.zed_delta.active_worktree_id)
                    .map_or(0, |wt| wt.head_op_id);
                let target_op_id = self
                    .zed_delta
                    .ops()
                    .iter()
                    .rev()
                    .find(|op| op.op_id < cur_head)
                    .map_or(0, |op| op.op_id);
                self.zed_delta.rewind_active_worktree(target_op_id, kiosk)?;
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let worktree_id = self.zed_delta.active_worktree_id.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_rewind(
                            &srx_proto::DeltaRewindReq {
                                worktree_id,
                                target_op_id,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!(
                    "Rewound virtual worktree {} to op #{target_op_id}.",
                    self.zed_delta.active_worktree_id
                );
            }
            "delta: inspect blame" => {
                let Some((rel, ln)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.clone(), d.cursor_line + 1))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(op) = self.zed_delta.agent_blame_at(&rel, ln) {
                    self.status_message = format!(
                        "Blame {rel}:{ln} -> {} ({}): {}",
                        op.author.short_label(),
                        op.change_id_hex,
                        op.summary
                    );
                } else {
                    #[cfg(unix)]
                    if let Some(sd) = self.shell.daemon_state_dir() {
                        let rel_bg = rel.clone();
                        self.status_message = format!("Checking Delta blame for {rel}:{ln}...");
                        let _ = self.dispatch_bg_ipc(move || {
                            let remote_op = crate::daemon::DesktopDaemonClient::new(sd)
                                .delta_blame(&srx_proto::DeltaBlameReq {
                                    file_path: rel_bg.clone(),
                                    line_1based: ln,
                                })
                                .ok()
                                .and_then(|resp| resp.op);
                            Box::new(move |view| {
                                if let Some(op) = remote_op {
                                    view.status_message = format!(
                                        "Blame {rel_bg}:{ln} -> {} ({}): {}",
                                        op.author_label, op.change_id_hex, op.summary
                                    );
                                } else {
                                    view.status_message =
                                        format!("No Delta provenance recorded for {rel_bg}:{ln}.");
                                }
                            })
                        });
                    } else {
                        self.status_message =
                            format!("No Delta provenance recorded for {rel}:{ln}.");
                    }
                    #[cfg(not(unix))]
                    {
                        self.status_message =
                            format!("No Delta provenance recorded for {rel}:{ln}.");
                    }
                }
            }
            "delta: add comment" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel, ln)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.clone(), d.cursor_line + 1))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let cid = self.zed_delta.add_comment(
                    &rel,
                    ln,
                    "local-peer",
                    "Review note anchored to active line",
                    kiosk,
                )?;
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let op_id = self
                        .zed_delta
                        .agent_blame_at(&rel, ln)
                        .map_or(0, |op| op.op_id);
                    let thread_id = self.zed_delta.active_thread_id.clone();
                    let file_path = rel.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_comment(
                            &srx_proto::DeltaCommentReq {
                                action: "add".to_owned(),
                                comment_id: None,
                                thread_id,
                                file_path,
                                line_1based: ln,
                                op_id,
                                author: "local-peer".to_owned(),
                                body: "Review note anchored to active line".to_owned(),
                                resolved: false,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!("Added review comment #{cid} at {rel}:{ln}.");
            }
            "delta: share thread link" => {
                let link = self
                    .zed_delta
                    .build_share_link("https://relay.local.sharbh", kiosk)?;
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let thread_id = self.zed_delta.active_thread_id.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_share(
                            &srx_proto::DeltaShareReq {
                                thread_id,
                                relay_url: "https://relay.local.sharbh".to_owned(),
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!("Shared self-hosted thread: {link}");
            }
            "delta: toggle preview" => {
                let open = self.zed_delta.toggle_embedded_preview(None, kiosk)?;
                self.status_message = if open {
                    "Opened embedded Delta preview.".to_owned()
                } else {
                    "Closed embedded Delta preview.".to_owned()
                };
            }
            "settings: import vscode" => {
                let summary = self.run_passive_vscode_import()?;
                self.status_message = format!(
                    "VS Code passive import: {} settings, {} keybindings ({} blocked).",
                    summary.settings_imported,
                    summary.keybindings_imported,
                    summary.blocked_security_keys.len()
                );
            }
            "view: toggle centered layout" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let next = !self.centered_layout_enabled;
                self.shell
                    .dispatch_ide_action(crate::ide::IdeAction::SetCenteredLayout {
                        enabled: next,
                        max_width_px: 1_040,
                    })?;
                self.centered_layout_enabled = next;
                self.status_message = format!(
                    "Centered layout {}.",
                    if next { "enabled" } else { "disabled" }
                );
            }
            "layout: save current" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.shell
                    .dispatch_ide_action(crate::ide::IdeAction::SaveNamedLayout {
                        name: "default".to_owned(),
                    })?;
                self.status_message = "Saved named layout 'default'.".to_owned();
            }
            "editor: resolve conflict ours" => {
                let ok = self.resolve_first_active_conflict(srx_editor::MergeResolution::Ours)?;
                self.status_message = if ok {
                    "Resolved merge conflict using Ours.".to_owned()
                } else {
                    "No unresolved merge conflicts.".to_owned()
                };
            }
            "editor: resolve conflict theirs" => {
                let ok = self.resolve_first_active_conflict(srx_editor::MergeResolution::Theirs)?;
                self.status_message = if ok {
                    "Resolved merge conflict using Theirs.".to_owned()
                } else {
                    "No unresolved merge conflicts.".to_owned()
                };
            }
            "editor: resolve conflict both" => {
                let ok =
                    self.resolve_first_active_conflict(srx_editor::MergeResolution::BothOursFirst)?;
                self.status_message = if ok {
                    "Resolved merge conflict using Both.".to_owned()
                } else {
                    "No unresolved merge conflicts.".to_owned()
                };
            }
            "lsp: dismiss popups" => {
                self.shell.ide_mut().lsp_overlay.dismiss_popups();
                self.status_message = "Dismissed LSP popups.".to_owned();
            }
            "preview: pdf next page" => {
                let cur = self.shell.subsystems().pdf_viewer.current_page;
                let max = self.shell.subsystems().pdf_viewer.total_pages.max(1);
                let next = cur.saturating_add(1).min(max);
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PdfGotoPage { page: next },
                )?;
                self.status_message = format!("PDF page {next}/{max}.");
            }
            "preview: pdf prev page" => {
                let cur = self.shell.subsystems().pdf_viewer.current_page;
                let prev = cur.saturating_sub(1).max(1);
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PdfGotoPage { page: prev },
                )?;
                self.status_message = format!("PDF page {prev}.");
            }
            "preview: pdf zoom in" => {
                let cur = self.shell.subsystems().pdf_viewer.zoom_pct;
                let next = self
                    .shell
                    .subsystems_mut()
                    .pdf_viewer
                    .set_zoom(cur.saturating_add(25));
                self.status_message = format!("PDF zoom {next}%.");
            }
            "preview: pdf zoom out" => {
                let cur = self.shell.subsystems().pdf_viewer.zoom_pct;
                let next = self
                    .shell
                    .subsystems_mut()
                    .pdf_viewer
                    .set_zoom(cur.saturating_sub(25));
                self.status_message = format!("PDF zoom {next}%.");
            }
            "preview: media next" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let next = self
                    .shell
                    .subsystems_mut()
                    .media_carousel
                    .advance()
                    .map(|i| i.label.clone());
                self.status_message = match next {
                    Some(lbl) => format!("Media: {lbl}."),
                    None => "Media carousel empty.".to_owned(),
                };
            }
            "preview: toggle markdown sync" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let md = &mut self.shell.subsystems_mut().markdown_sync;
                md.enabled = !md.enabled;
                self.status_message = format!(
                    "Markdown scroll sync {}.",
                    if md.enabled { "enabled" } else { "disabled" }
                );
            }
            _ => {
                return Err(SurfaceError::Platform(format!(
                    "unknown palette action: {action_id}"
                )));
            }
        }
        Ok(())
    }

    /// Sets the active configuration scope (`UserGlobal` or `Workspace`).
    pub fn set_settings_scope(&mut self, scope: srx_kit::SettingScope) {
        self.settings_scope = scope;
        self.status_message = format!("Settings scope: {scope:?}.");
    }

    /// Resolves a specific conflict ID in the active buffer's 3-way merge document.
    pub fn resolve_active_merge_conflict(
        &mut self,
        conflict_id: u32,
        resolution: srx_editor::MergeResolution,
    ) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(rel) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active document for merge resolution".to_owned(),
            ));
        };
        let Some(buf) = self.shell.ide_mut().buffers.get_mut(&rel) else {
            return Ok(false);
        };
        Ok(buf.resolve_merge_conflict(conflict_id, resolution))
    }

    fn resolve_first_active_conflict(
        &mut self,
        resolution: srx_editor::MergeResolution,
    ) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(rel) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active document for merge resolution".to_owned(),
            ));
        };
        let first_id = self
            .shell
            .ide()
            .buffers
            .get(&rel)
            .and_then(|b| b.merge_doc.as_ref())
            .and_then(|m| {
                m.regions.iter().find_map(|r| match r {
                    srx_editor::MergeRegion::Conflict {
                        id,
                        resolution: srx_editor::MergeResolution::Unresolved,
                        ..
                    } => Some(*id),
                    _ => None,
                })
            });
        let Some(cid) = first_id else {
            return Ok(false);
        };
        self.resolve_active_merge_conflict(cid, resolution)
    }

    /// Validates whether a declared task can run under current Workspace Trust and auto-run rules.
    pub fn check_or_run_ui_task(&mut self, label: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.shell.subsystems().tasks.can_run(label)?;
        self.status_message = format!("Task '{label}' authorized for execution.");
        Ok(())
    }

    /// Terminates a non-protected process entry inside the Process Explorer panel.
    pub fn terminate_ui_process(&mut self, pid: u32) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.shell.subsystems_mut().processes.terminate(pid)?;
        self.status_message = format!("Stopped worker process PID {pid}.");
        Ok(())
    }

    /// Toggles modified-only filtering inside the Editor Settings view.
    pub fn toggle_settings_modified_only(&mut self) -> bool {
        self.settings_modified_only = !self.settings_modified_only;
        self.settings_modified_only
    }

    /// Toggles raw key/value display inside the Editor Settings view.
    pub fn toggle_settings_raw_view(&mut self) -> bool {
        self.settings_raw_view = !self.settings_raw_view;
        self.settings_raw_view
    }

    /// Applies a typed boolean setting override under the active scope and syncs UI toggles.
    pub fn set_ide_setting_bool(&mut self, key: &str, value: bool) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.shell.ide_mut().settings_search.apply_override(
            self.settings_scope,
            key.to_owned(),
            srx_kit::SettingValue::Bool(value),
        )?;
        match key {
            "editor.minimap.enabled" => self.minimap_visible = value,
            "breadcrumbs.enabled" => self.breadcrumbs_visible = value,
            "editor.stickyScroll.enabled" => self.sticky_scroll_visible = value,
            _ => {}
        }
        self.status_message = format!("{key} = {value} ({:?}).", self.settings_scope);
        Ok(())
    }

    /// Switches the active UI locale tag via `srx_kit::I18nCatalog`.
    pub fn set_ui_locale(&mut self, tag: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let parsed = srx_kit::LocaleTag::parse(tag)?;
        let normalized = parsed.as_str().to_owned();
        self.shell.ide_mut().i18n.set_active_locale(parsed);
        self.status_message = format!("UI locale: {normalized}.");
        Ok(())
    }

    /// Passively scans `.vscode/*` and `*.code-workspace` without executing scripts or tasks.
    pub fn run_passive_vscode_import(&mut self) -> Result<VsCodeImportUiSummary, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(root) = self.workspace.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace root open for VS Code import".to_owned(),
            ));
        };
        if !is_non_symlink_dir(&root) {
            return Err(SurfaceError::Platform(
                "workspace root must be a non-symlink directory for VS Code import".to_owned(),
            ));
        }
        let mut summary = VsCodeImportUiSummary::default();
        let vscode_dir = root.join(".vscode");
        if is_non_symlink_dir(&vscode_dir) {
            let settings_path = vscode_dir.join("settings.json");
            if let Some(raw) = read_vscode_regular_utf8_capped(&settings_path) {
                let imported = srx_kit::import_vscode_settings_jsonc(&raw)?;
                summary.settings_imported = imported.imported_keys.len();
                summary.settings_ignored = imported.skipped_keys.len();
                summary.blocked_security_keys = imported.blocked_security_keys;
                if let Some(enabled) = imported.minimap_enabled {
                    self.minimap_visible = enabled;
                    let _ = self.shell.ide_mut().settings_search.apply_override(
                        srx_kit::SettingScope::Workspace,
                        "editor.minimap.enabled",
                        srx_kit::SettingValue::Bool(enabled),
                    );
                }
                if let Some(enabled) = imported.sticky_scroll_enabled {
                    self.sticky_scroll_visible = enabled;
                    let _ = self.shell.ide_mut().settings_search.apply_override(
                        srx_kit::SettingScope::Workspace,
                        "editor.stickyScroll.enabled",
                        srx_kit::SettingValue::Bool(enabled),
                    );
                }
                summary.notes.push(
                    "Parsed .vscode/settings.json passively (zero script execution).".to_owned(),
                );
            }
            let kb_path = vscode_dir.join("keybindings.json");
            if let Some(raw) = read_vscode_regular_utf8_capped(&kb_path) {
                let imported = srx_kit::import_vscode_keybindings_jsonc(&raw)?;
                summary.keybindings_imported = imported.len();
                for item in imported {
                    if !item.is_removal {
                        self.shell.ide_mut().keybindings_editor.set_override(
                            item.command,
                            item.key,
                            item.when,
                        );
                    }
                }
                summary
                    .notes
                    .push("Parsed .vscode/keybindings.json passively.".to_owned());
            }
            if is_non_symlink_file(&vscode_dir.join("tasks.json")) {
                summary.tasks_detected = 1;
                summary.notes.push(
                    "Detected .vscode/tasks.json (auto-run denied; use srx ide import-vscode)."
                        .to_owned(),
                );
            }
        }
        if let Ok(entries) = std::fs::read_dir(&root) {
            for ent in entries.flatten().take(MAX_VSCODE_WORKSPACE_SCAN_ENTRIES) {
                if ent
                    .file_type()
                    .is_ok_and(|ft| !ft.is_symlink() && ft.is_file())
                    && ent.path().extension().and_then(|e| e.to_str()) == Some("code-workspace")
                {
                    summary.workspace_files_detected += 1;
                }
            }
        }
        self.vscode_import_summary = Some(summary.clone());
        self.status_message = format!(
            "Imported {} settings and {} keybindings ({} blocked).",
            summary.settings_imported,
            summary.keybindings_imported,
            summary.blocked_security_keys.len()
        );
        Ok(summary)
    }

    /// Returns `true` when the active terminal needs a `SIGWINCH` resize RPC.
    pub fn last_term_bounds_resize_needed(&self, cols: u16, rows: u16) -> bool {
        let Some(sid) = &self.selected_session else {
            return false;
        };
        self.last_term_dims.get(sid).copied() != Some((cols, rows))
    }

    /// Resizes the selected PTY session in both `TerminalScreen` and `srxd` (blocked in TV kiosk).
    pub fn resize_selected_session(&mut self, cols: u16, rows: u16) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let c = cols.clamp(MIN_TERM_COLS as u16, MAX_TERM_COLS as u16);
        let r = rows.clamp(MIN_TERM_ROWS as u16, MAX_TERM_ROWS as u16);
        let Some(sid) = self.selected_session.clone() else {
            return Ok(());
        };
        if self.last_term_dims.get(&sid).copied() == Some((c, r)) {
            return Ok(());
        }
        self.last_term_dims.insert(sid.clone(), (c, r));
        self.terminal_emulators
            .entry(sid.clone())
            .or_insert_with(|| TerminalScreen::new(usize::from(c), usize::from(r)))
            .resize(usize::from(c), usize::from(r));
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::ResizeSession(SessionResizeReq {
                    session_id: sid,
                    cols: c,
                    rows: r,
                }))?;
        }
        Ok(())
    }

    pub(crate) fn term_render_cache_handle(
        &self,
    ) -> Rc<RefCell<crate::gpui::pty::TerminalRenderCache>> {
        Rc::clone(&self.term_render_cache)
    }

    pub(crate) fn code_decoration_cache_handle(
        &self,
    ) -> Rc<RefCell<crate::gpui::code::LineDecorationCache>> {
        Rc::clone(&self.code_decoration_cache)
    }

    pub(crate) fn term_bounds_cell(&self) -> Rc<Cell<Option<Bounds<Pixels>>>> {
        Rc::clone(&self.last_term_bounds_cell)
    }

    pub(crate) fn term_metrics_cell(&self) -> Rc<Cell<(f32, f32)>> {
        Rc::clone(&self.last_term_metrics_cell)
    }

    pub(crate) fn recorded_term_dims(&self, sid: &str) -> Option<(u16, u16)> {
        self.last_term_dims.get(sid).copied()
    }

    /// Schedules a debounced async PTY resize outside GPUI prepaint (`design/workbench.md` Wave 3).
    pub fn schedule_debounced_term_resize(
        &mut self,
        cols: u16,
        rows: u16,
        cx: &mut Context<'_, Self>,
    ) {
        if self.shell.is_kiosk_tv() {
            return;
        }
        let c = cols.clamp(MIN_TERM_COLS as u16, MAX_TERM_COLS as u16);
        let r = rows.clamp(MIN_TERM_ROWS as u16, MAX_TERM_ROWS as u16);
        let Some(sid) = self.selected_session.clone() else {
            return;
        };
        if self.last_term_dims.get(&sid).copied() == Some((c, r))
            || self.pending_term_resize_dims.as_ref() == Some(&(sid.clone(), c, r))
        {
            return;
        }
        self.pending_term_resize_seq = self.pending_term_resize_seq.wrapping_add(1);
        let seq = self.pending_term_resize_seq;
        self.pending_term_resize_dims = Some((sid.clone(), c, r));
        let debounce_ms = crate::gpui::pty::TERM_RESIZE_DEBOUNCE_MS;
        self.term_resize_task = Some(cx.spawn(
            async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
                cx.background_executor()
                    .timer(Duration::from_millis(debounce_ms))
                    .await;
                let Ok(dispatch_target) = this.update(cx, |view, cx| {
                    if view.pending_term_resize_seq != seq || view.shell.is_kiosk_tv() {
                        return None;
                    }
                    view.pending_term_resize_dims = None;
                    if view.last_term_dims.get(&sid).copied() == Some((c, r)) {
                        return None;
                    }
                    view.last_term_dims.insert(sid.clone(), (c, r));
                    view.terminal_emulators
                        .entry(sid.clone())
                        .or_insert_with(|| TerminalScreen::new(usize::from(c), usize::from(r)))
                        .resize(usize::from(c), usize::from(r));
                    view.mark_region_dirty(PartRegion::TerminalDock);
                    cx.notify();
                    if view.shell.live_state().connected {
                        if view.daemon_worker.is_some() {
                            let _ = view.submit_daemon_action(
                                DesktopLiveAction::ResizeSession(SessionResizeReq {
                                    session_id: sid.clone(),
                                    cols: c,
                                    rows: r,
                                }),
                                Some(sid),
                                false,
                            );
                            None
                        } else {
                            view.shell
                                .daemon_state_dir()
                                .map(|state_dir| (state_dir, sid.clone(), c, r))
                        }
                    } else {
                        None
                    }
                }) else {
                    return;
                };
                if let Some((state_dir, sid, c, r)) = dispatch_target {
                    let _ = cx
                        .background_executor()
                        .spawn(async move {
                            let _ = DesktopDaemonClient::new(state_dir).execute(
                                DesktopLiveAction::ResizeSession(SessionResizeReq {
                                    session_id: sid,
                                    cols: c,
                                    rows: r,
                                }),
                            );
                        })
                        .await;
                }
            },
        ));
    }

    /// Converts window pixel coordinates into `(row, col)` inside the terminal viewport.
    pub fn pixel_to_term_cell(&self, pos: gpui::Point<Pixels>) -> Option<(usize, usize)> {
        let bounds = self.last_term_bounds_cell.get().or(self.last_term_bounds)?;
        let (cell_w, line_h) = self.last_term_metrics_cell.get();
        let x: f32 = (pos.x - bounds.origin.x).into();
        let y: f32 = (pos.y - bounds.origin.y).into();
        let (pad_x, pad_y, _, _) =
            crate::gpui::tokens::pty_padding_insets_px(self.effective_density_metrics());
        let col = ((x - pad_x).max(0.0) / cell_w.max(4.0)).floor() as usize;
        let row = ((y - pad_y).max(0.0) / line_h.max(8.0)).floor() as usize;
        let sid = self.selected_session.as_deref()?;
        let term = self.terminal_emulators.get(sid)?;
        Some((
            row.min(term.rows().saturating_sub(1)),
            col.min(term.cols().saturating_sub(1)),
        ))
    }

    /// Scrolls the active terminal viewport by pixel delta (preserving fractional trackpad steps).
    pub fn scroll_active_terminal_px(&mut self, dy_px: f32) {
        self.term_scroll_accum_px += dy_px;
        let step = crate::gpui::tokens::TERM_LINE_H;
        let lines = (self.term_scroll_accum_px / step).trunc() as isize;
        if lines == 0 {
            return;
        }
        self.term_scroll_accum_px -= (lines as f32) * step;
        if let Some(sid) = &self.selected_session
            && let Some(term) = self.terminal_emulators.get_mut(sid)
        {
            if lines > 0 {
                term.scroll_up(lines as usize);
            } else {
                term.scroll_down((-lines) as usize);
            }
        }
    }

    /// Returns the active terminal viewport to the live bottom row.
    pub fn snap_active_terminal_bottom(&mut self) {
        if let Some(sid) = &self.selected_session
            && let Some(term) = self.terminal_emulators.get_mut(sid)
        {
            term.snap_to_bottom();
        }
    }

    /// Copies the active terminal text selection, if any.
    pub fn copy_terminal_selection(&mut self) -> Option<String> {
        let (a, b) = self.term_selection?;
        let sid = self.selected_session.as_deref()?;
        let term = self.terminal_emulators.get(sid)?;
        let text = term.extract_selection(a, b);
        if text.is_empty() {
            None
        } else {
            self.status_message = format!("Copied {} chars.", text.len());
            Some(text)
        }
    }

    /// Sanitizes and pastes text into the focused terminal obeying DEC `?2004`.
    pub fn paste_into_terminal(&mut self, raw: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let bracketed = self
            .selected_session
            .as_deref()
            .and_then(|sid| self.terminal_emulators.get(sid))
            .is_some_and(TerminalScreen::bracketed_paste_enabled);
        let payload = format_pty_paste(raw, bracketed).map_err(SurfaceError::Platform)?;
        self.snap_active_terminal_bottom();
        self.send_session_input(payload)
    }

    /// Toggles or focuses the docked interactive terminal drawer.
    pub fn toggle_terminal_drawer(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Read-only TV kiosk blocks interactive terminal.".to_owned();
            return;
        }
        let t0 = std::time::Instant::now();
        let was_open = self.terminal_drawer_open;
        if !self.terminal_drawer_open {
            self.push_focus_frame(PartRegion::MainStage, self.current_drawer_tool());
            self.terminal_drawer_open = true;
            if self.shell.live_state().connected && self.selected_session.is_none() {
                let _ = self.spawn_shell_session();
            }
            self.active_input = InputTarget::TerminalLive;
            self.status_message = "Terminal focused.".to_owned();
        } else if self.active_input != InputTarget::TerminalLive {
            self.active_input = InputTarget::TerminalLive;
            self.status_message = "Terminal focused.".to_owned();
        } else {
            self.terminal_drawer_open = false;
            let _ = self.restore_focus_frame();
            self.active_input = InputTarget::None;
            self.status_message = "Terminal hidden.".to_owned();
        }
        self.mark_region_dirty(PartRegion::TerminalDock);
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let ts_ms = u64::try_from(self.morph_clock_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !was_open && self.terminal_drawer_open {
            self.shell
                .record_shell_perf(srx_kit::ShellPerfMetric::DrawerOpenUs, elapsed_us, ts_ms);
        } else if was_open && !self.terminal_drawer_open {
            let _ = self.shell.sample_and_enforce_pss_budget(
                self.inspector_open || self.terminal_drawer_open,
                ts_ms,
            );
        }
    }

    /// Restarts the background stream loop if it halted under `Dormant0Hz` and is now active.
    pub fn wake_live_stream_loop(&mut self, cx: &mut Context<'_, Self>) {
        if !self.live_stream_loop_running && self.stream_interval_ms().is_some() {
            self.start_live_stream_loop(cx);
        }
    }

    /// Spawns a paced background loop that halts completely under `Dormant0Hz`.
    pub fn start_live_stream_loop(&mut self, cx: &mut Context<'_, Self>) {
        if self.live_stream_loop_running || self.stream_interval_ms().is_none() {
            return;
        }
        self.start_daemon_worker(cx);
        self.live_stream_loop_running = true;
        cx.spawn(async move |this: WeakEntity<Self>, cx: &mut AsyncApp| {
            let started = std::time::Instant::now();
            let mut swarm_elapsed_ms: u64 = 0;
            let mut pressure_elapsed_ms: u64 = 0;
            let mut cached_client: Option<(PathBuf, std::sync::Arc<DesktopDaemonClient>)> = None;
            loop {
                let Ok((interval, tier, kiosk_tv, state_dir_opt, has_worker, targets)) = this
                    .read_with(cx, |view, _| {
                        let mut reqs = Vec::new();
                        for sess in view.shell.live_state().sessions.iter().take(4) {
                            let cursor = *view.session_cursors.get(&sess.session_id).unwrap_or(&0);
                            reqs.push((sess.session_id.clone(), cursor));
                        }
                        (
                            view.stream_interval_ms(),
                            view.active_pacing_tier(),
                            view.shell.is_kiosk_tv(),
                            view.shell.daemon_state_dir(),
                            view.daemon_worker.is_some(),
                            reqs,
                        )
                    })
                else {
                    break;
                };
                let Some(wait_ms) = interval else {
                    let _ = this.update(cx, |view, _| {
                        view.live_stream_loop_running = false;
                    });
                    break;
                };
                if tier == PacingTier::Dormant0Hz {
                    let _ = this.update(cx, |view, _| {
                        view.live_stream_loop_running = false;
                    });
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(wait_ms))
                    .await;
                let elapsed_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                let Ok(should_wake) =
                    this.update(cx, |view, _| view.shell.pacer.should_wake(elapsed_us, tier))
                else {
                    break;
                };
                if !should_wake {
                    continue;
                }
                swarm_elapsed_ms = swarm_elapsed_ms.saturating_add(wait_ms);
                pressure_elapsed_ms = pressure_elapsed_ms.saturating_add(wait_ms);

                if kiosk_tv {
                    if has_worker {
                        let updated = this.update(cx, |view, _| {
                            view.tv_minute_tick = started.elapsed().as_secs() / 60;
                            let _ =
                                view.submit_daemon_action(DesktopLiveAction::Refresh, None, true);
                        });
                        if updated.is_err() {
                            break;
                        }
                    } else if let Some(state_dir) = state_dir_opt {
                        let client = match &cached_client {
                            Some((dir, c)) if *dir == state_dir => std::sync::Arc::clone(c),
                            _ => {
                                let c = std::sync::Arc::new(DesktopDaemonClient::new(
                                    state_dir.clone(),
                                ));
                                cached_client = Some((state_dir, std::sync::Arc::clone(&c)));
                                c
                            }
                        };
                        let refresh_res = cx
                            .background_executor()
                            .spawn(async move { client.execute(DesktopLiveAction::Refresh) })
                            .await;
                        let updated = this.update(cx, |view, cx| {
                            view.tv_minute_tick = started.elapsed().as_secs() / 60;
                            match refresh_res {
                                Ok(DesktopLiveResult::Snapshot(snapshot)) => {
                                    view.tv_disconnected_secs = 0;
                                    view.shell.daemon_snapshot = snapshot.to_snapshot();
                                    view.mark_region_dirty(PartRegion::StatusBar);
                                }
                                _ => {
                                    view.tv_disconnected_secs =
                                        view.tv_disconnected_secs.saturating_add(1);
                                    view.mark_region_dirty(PartRegion::StatusBar);
                                }
                            }
                            cx.notify();
                        });
                        if updated.is_err() {
                            break;
                        }
                    }
                    continue;
                }

                if !targets.is_empty() && has_worker {
                    let queued = this.update(cx, |view, _| {
                        for (sid, after_seq) in targets {
                            let _ = view.submit_daemon_action(
                                DesktopLiveAction::ReadSession(SessionReadReq {
                                    session_id: sid.clone(),
                                    after_seq,
                                    max_bytes: Some(16_384),
                                }),
                                Some(sid),
                                false,
                            );
                        }
                    });
                    if queued.is_err() {
                        break;
                    }
                }
                if swarm_elapsed_ms >= 1000 && has_worker {
                    swarm_elapsed_ms = 0;
                    let queued = this.update(cx, |view, _| {
                        let _ = view.submit_daemon_action(
                            DesktopLiveAction::SubscribeSwarmEvents(SwarmEventSubscribeRequest {
                                run_id: None,
                                max_events: 16,
                            }),
                            None,
                            true,
                        );
                    });
                    if queued.is_err() {
                        break;
                    }
                }
                if pressure_elapsed_ms >= 2_000
                    && let Some(state_dir) = state_dir_opt
                {
                    pressure_elapsed_ms = 0;
                    let ack_state_dir = state_dir.clone();
                    let fetched = cx
                        .background_executor()
                        .spawn(async move {
                            DesktopDaemonClient::new(state_dir)
                                .subscribe_ui_pressure(Duration::from_millis(25))
                        })
                        .await;
                    if let Ok(events) = fetched
                        && !events.is_empty()
                    {
                        let push_res = this.update(cx, |view, cx| {
                            let (applied, yield_ack) = view.apply_live_pressure_events(&events);
                            if applied > 0 {
                                cx.notify();
                            }
                            yield_ack
                        });
                        match push_res {
                            Ok(Some(ack)) => {
                                cx.background_executor()
                                    .spawn(async move {
                                        let _ = DesktopDaemonClient::new(ack_state_dir)
                                            .report_ui_effects_yield_ack(&ack);
                                    })
                                    .detach();
                            }
                            Ok(None) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        })
        .detach();
    }

    fn active_worktree_id(&self) -> Option<String> {
        self.selected_worktree.clone().or_else(|| {
            self.shell
                .live_state()
                .worktrees
                .first()
                .map(|w| w.id.clone())
        })
    }

    fn apply_worktree_patch_via_daemon(
        &mut self,
        patch_utf8: String,
        cached: bool,
        reverse: bool,
    ) -> Result<(), SurfaceError> {
        if self.shell.daemon_state_dir().is_none() {
            return Ok(());
        }
        let Some(id) = self.active_worktree_id() else {
            return Ok(());
        };
        let res = self
            .shell
            .dispatch_live_action(DesktopLiveAction::WorktreeApplyPatch(
                WorktreeApplyPatchReq {
                    id,
                    patch_utf8,
                    cached,
                    reverse,
                },
            ))?;
        match res {
            DesktopLiveResult::WorktreePatchApplied(_) => Ok(()),
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response for patch apply".to_owned(),
            )),
        }
    }

    fn format_hunk_patch(&self, hunk: &ReviewHunkEntry) -> String {
        let default_old = format!("--- a/{}", hunk.path);
        let default_new = format!("+++ b/{}", hunk.path);
        let (old_hdr, new_hdr) = self
            .hunk_headers
            .get(&hunk.change_id.0)
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .unwrap_or((default_old.as_str(), default_new.as_str()));
        let mut patch = format!("{old_hdr}\n{new_hdr}\n{}", hunk.text);
        if !patch.ends_with('\n') {
            patch.push('\n');
        }
        patch
    }

    /// Sorts unified diff sections by security risk tier before applying `max_bytes`.
    pub fn sort_diff_by_risk_manifest(diff_text: &str, max_bytes: usize) -> (String, usize) {
        if !diff_text.starts_with("diff --git ") && !diff_text.contains("\ndiff --git ") {
            let truncated = truncate_utf8_bytes(diff_text, max_bytes);
            let dropped = usize::from(truncated.len() < diff_text.len());
            return (truncated.to_owned(), dropped);
        }
        let mut sections: Vec<(u8, usize, &str)> = Vec::new();
        let mut start = 0usize;
        let mut idx = 0usize;
        for (byte_pos, _) in diff_text.match_indices("\ndiff --git ") {
            let sec = &diff_text[start..=byte_pos];
            if !sec.trim().is_empty() {
                sections.push((Self::diff_section_risk_tier(sec), idx, sec));
                idx += 1;
            }
            start = byte_pos + 1;
        }
        let tail = &diff_text[start..];
        if !tail.trim().is_empty() {
            sections.push((Self::diff_section_risk_tier(tail), idx, tail));
        }
        sections.sort_by_key(|(tier, orig, _)| (*tier, *orig));

        let mut out = String::with_capacity(diff_text.len().min(max_bytes));
        let mut dropped = 0usize;
        for (_, _, sec) in sections {
            if out.len().saturating_add(sec.len()) <= max_bytes {
                out.push_str(sec);
            } else if out.is_empty() {
                out.push_str(truncate_utf8_bytes(sec, max_bytes));
                dropped += 1;
            } else {
                dropped += 1;
            }
        }
        (out, dropped)
    }

    fn diff_section_risk_tier(section: &str) -> u8 {
        let header = section.lines().next().unwrap_or("");
        let path = header
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches("b/")
            .to_ascii_lowercase();
        if path.ends_with("cargo.lock")
            || path.ends_with("package-lock.json")
            || path.ends_with("pnpm-lock.yaml")
            || path.ends_with("yarn.lock")
            || path.ends_with(".min.js")
            || path.ends_with(".svg")
            || path.contains("generated/")
        {
            return 3;
        }
        if path.contains("auth")
            || path.contains("policy")
            || path.contains("cedar")
            || path.contains("crypto")
            || path.contains("identity")
            || path.contains("sandbox")
            || path.contains("security")
            || path.contains("secret")
            || path.contains("proto")
            || path.contains("kernel")
            || path.contains("ddl")
            || path.contains("migration")
            || path.ends_with("cargo.toml")
        {
            return 0;
        }
        if path.ends_with(".rs")
            || path.ends_with(".swift")
            || path.ends_with(".kt")
            || path.ends_with(".ts")
            || path.ends_with(".tsx")
            || path.ends_with(".go")
            || path.ends_with(".c")
            || path.ends_with(".h")
            || path.ends_with(".sql")
        {
            return 1;
        }
        2
    }

    /// Loads unified diff text into `shell.diff_review` and returns the hunk count.
    pub fn load_unified_diff(&mut self, diff_text: &str) -> usize {
        let (bounded, dropped_files) =
            Self::sort_diff_by_risk_manifest(diff_text, MAX_WORKTREE_DIFF_BYTES);
        let (hunks, headers, parser_truncated) = parse_unified_diff_with_headers(&bounded);
        let count = hunks.len();
        if let Some((turn_id, title)) = self.ag.latest_prompt_turn() {
            let wt_id = self.selected_worktree.clone();
            for hunk in &hunks {
                if self.ag.provenance_for(&hunk.change_id).is_none() {
                    self.ag.record_provenance(
                        hunk.change_id,
                        turn_id,
                        title.clone(),
                        wt_id.clone(),
                    );
                }
            }
        }
        self.shell.diff_review.hunks = hunks;
        self.hunk_headers = headers;
        self.diff_truncated = dropped_files > 0 || parser_truncated;
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = if self.diff_truncated {
            format!(
                "Loaded {count} diff hunks (truncated; {dropped_files} low-risk file(s) deferred)."
            )
        } else {
            format!("Loaded {count} diff hunks.")
        };
        count
    }

    /// Loads `git diff` from the selected worktree path (read-only, hardened config).
    pub fn load_selected_worktree_diff(&mut self) -> Result<usize, SurfaceError> {
        self.load_selected_worktree_diff_via_daemon(false)
    }

    /// Loads a read-only unified diff (`working tree` or `staged`) over live `srxd` `CMD_WORKTREE_DIFF`.
    pub fn load_selected_worktree_diff_via_daemon(
        &mut self,
        cached: bool,
    ) -> Result<usize, SurfaceError> {
        let wt_id = self
            .selected_worktree
            .clone()
            .or_else(|| {
                self.shell
                    .live_state()
                    .worktrees
                    .first()
                    .map(|w| w.id.clone())
            })
            .ok_or_else(|| SurfaceError::Platform("no worktree available for diff".to_owned()))?;
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::WorktreeDiff(WorktreeDiffReq {
                id: wt_id,
                cached,
            }))?;
        match result {
            DesktopLiveResult::WorktreeDiff(resp) => {
                let count = self.load_unified_diff(&resp.diff_utf8);
                self.diff_truncated |= resp.truncated;
                let kind = if cached { "staged" } else { "working tree" };
                let suffix = if self.diff_truncated {
                    ", truncated"
                } else {
                    ""
                };
                self.status_message = format!("Loaded {count} {kind} diff hunk(s){suffix}.");
                Ok(count)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Toggles diff scope between `LastTurnOnly` and `CumulativeUnreviewed`.
    pub fn toggle_diff_scope(&mut self) -> DiffScopeMode {
        let current = self.shell.diff_review.scope;
        let next = match current {
            DiffScopeMode::LastTurnOnly => DiffScopeMode::CumulativeUnreviewed,
            DiffScopeMode::CumulativeUnreviewed => DiffScopeMode::LastTurnOnly,
        };
        match self.shell.dispatch_intent(UiIntent::SetDiffScope(next)) {
            Ok(_) => {
                self.status_message = match next {
                    DiffScopeMode::LastTurnOnly => "Diff scope: Last Turn.".to_owned(),
                    DiffScopeMode::CumulativeUnreviewed => "Diff scope: All Unreviewed.".to_owned(),
                };
                next
            }
            Err(_) => {
                self.status_message = "Read-only TV kiosk blocks diff scope changes.".to_owned();
                current
            }
        }
    }

    /// Moves diff hunk selection to the previous entry.
    pub fn select_prev_hunk(&mut self) {
        self.selected_hunk_index = self.selected_hunk_index.saturating_sub(1);
    }

    /// Moves diff hunk selection to the next entry.
    pub fn select_next_hunk(&mut self) {
        if self.selected_hunk_index + 1 < self.shell.diff_review.hunks.len() {
            self.selected_hunk_index += 1;
        }
    }

    /// Accepts, stages on Git when live, and removes the selected diff hunk (blocked in TV kiosk).
    pub fn accept_selected_hunk(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(hunk) = self
            .shell
            .diff_review
            .hunks
            .get(self.selected_hunk_index)
            .cloned()
        else {
            return Ok(());
        };
        let patch = self.format_hunk_patch(&hunk);
        self.apply_worktree_patch_via_daemon(patch, true, false)?;
        let removed = self
            .shell
            .diff_review
            .hunks
            .remove(self.selected_hunk_index);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.status_message = format!("Accepted hunk in {}.", removed.path);
        Ok(())
    }

    /// Rejects the selected agent hunk and reverse-applies it when live (`INV-SURF-17`).
    pub fn reject_selected_hunk(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(hunk) = self
            .shell
            .diff_review
            .hunks
            .get(self.selected_hunk_index)
            .cloned()
        else {
            return Ok(());
        };
        if hunk.is_human_edit {
            return Err(SurfaceError::Platform(
                "cannot reject human edit hunk".to_owned(),
            ));
        }
        let patch = self.format_hunk_patch(&hunk);
        self.apply_worktree_patch_via_daemon(patch, false, true)?;
        let removed = self
            .shell
            .diff_review
            .hunks
            .remove(self.selected_hunk_index);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.status_message = format!("Rejected hunk in {}.", removed.path);
        Ok(())
    }

    /// Accepts one pending diff hunk identified by `change_id` (blocked in TV kiosk mode).
    pub fn accept_diff_hunk(&mut self, change_id: ChangeId) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self
            .shell
            .diff_review
            .hunks
            .iter()
            .position(|h| h.change_id == change_id)
        else {
            return Ok(());
        };
        let hunk = self.shell.diff_review.hunks[pos].clone();
        if self.shell.daemon_state_dir().is_some() && self.active_worktree_id().is_some() {
            let patch = self.format_hunk_patch(&hunk);
            self.apply_worktree_patch_via_daemon(patch, true, false)?;
        }
        let removed = self.shell.diff_review.hunks.remove(pos);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = format!("Accepted hunk in {}.", removed.path);
        Ok(())
    }

    /// Rejects one pending agent hunk identified by `change_id` (`INV-SURF-17`, blocked in TV kiosk).
    pub fn reject_diff_hunk(&mut self, change_id: ChangeId) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self
            .shell
            .diff_review
            .hunks
            .iter()
            .position(|h| h.change_id == change_id)
        else {
            return Ok(());
        };
        let hunk = self.shell.diff_review.hunks[pos].clone();
        if hunk.is_human_edit {
            return Err(SurfaceError::Platform(
                "cannot reject human edit hunk".to_owned(),
            ));
        }
        if self.shell.daemon_state_dir().is_some() && self.active_worktree_id().is_some() {
            let patch = self.format_hunk_patch(&hunk);
            self.apply_worktree_patch_via_daemon(patch, false, true)?;
        }
        let removed = self.shell.diff_review.hunks.remove(pos);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = format!("Rejected hunk in {}.", removed.path);
        Ok(())
    }

    /// Rejects all agent hunks while preserving human edits (`INV-SURF-17`, blocked in TV kiosk).
    pub fn reject_all_agent_hunks(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let agent_patches: Vec<String> = self
            .shell
            .diff_review
            .hunks
            .iter()
            .filter(|h| !h.is_human_edit)
            .map(|h| self.format_hunk_patch(h))
            .collect();
        let mut applied_patches: Vec<String> = Vec::new();
        if self.shell.daemon_state_dir().is_some() && self.active_worktree_id().is_some() {
            for patch in agent_patches.iter().rev() {
                if let Err(err) = self.apply_worktree_patch_via_daemon(patch.clone(), false, true) {
                    for prev in applied_patches.iter().rev() {
                        let _ = self.apply_worktree_patch_via_daemon(prev.clone(), false, false);
                    }
                    return Err(err);
                }
                applied_patches.push(patch.clone());
            }
        }
        let _toast = self.shell.diff_review.reject_all()?;
        self.last_rejected_patches = applied_patches;
        self.selected_hunk_index = 0;
        self.status_message = "Rejected agent hunks. Human edits preserved.".to_owned();
        Ok(())
    }

    /// Restores the last rejected batch of agent hunks from the active undo toast.
    pub fn undo_reject_all(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(toast) = self.shell.diff_review.active_toast.clone() else {
            return Ok(());
        };
        if !self.last_rejected_patches.is_empty() {
            let patches = self.last_rejected_patches.clone();
            for patch in patches.iter().rev() {
                self.apply_worktree_patch_via_daemon(patch.clone(), false, false)?;
            }
            self.last_rejected_patches.clear();
        }
        self.shell.diff_review.restore_toast(toast.toast_id)?;
        self.status_message = "Restored rejected agent hunks.".to_owned();
        Ok(())
    }

    /// Approves or denies one pending approval item (blocked in TV kiosk mode).
    pub fn decide_approval(
        &mut self,
        approval_id: String,
        allow: bool,
    ) -> Result<(), SurfaceError> {
        let bound_digest = if let Some(rec) = self
            .shell
            .live_state()
            .approvals
            .iter()
            .find(|a| a.id == approval_id)
        {
            let elapsed_ms = self.approval_dwell_started_at.map_or(0, |t| {
                u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
            });
            crate::daemon::check_approval_dwell(rec, allow, elapsed_ms)?;
            Some(rec.canonical_payload_blake3())
        } else {
            None
        };
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::DecideApproval(ApprovalDecideReq {
                approval_id: approval_id.clone(),
                allow,
                actor: "desktop-user".to_owned(),
                note: None,
                payload_blake3: bound_digest,
            }))?;
        let verb = if allow { "Approved" } else { "Denied" };
        self.status_message = format!("{verb} {approval_id}.");
        self.refresh_daemon();
        let remaining = self
            .shell
            .live_state()
            .pending_approval_count
            .saturating_add(self.shell.live_state().open_gate_count);
        if remaining == 0 && self.approval_capsule_open {
            self.minimize_approval_capsule();
        }
        Ok(())
    }

    /// Resolves one open decision gate (blocked in TV kiosk mode).
    pub fn resolve_gate(&mut self, gate_id: String, decision: String) -> Result<(), SurfaceError> {
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ResolveGate(GateResolveReq {
                gate_id: gate_id.clone(),
                actor: "desktop-user".to_owned(),
                decision: decision.clone(),
                note: None,
            }))?;
        self.status_message = format!("Resolved gate {gate_id}: {decision}.");
        self.refresh_daemon();
        let remaining = self
            .shell
            .live_state()
            .pending_approval_count
            .saturating_add(self.shell.live_state().open_gate_count);
        if remaining == 0 && self.approval_capsule_open {
            self.minimize_approval_capsule();
        }
        Ok(())
    }

    /// Creates a new mobile pairing ticket via `srxd` (blocked in TV kiosk mode).
    pub fn create_pair_ticket(&mut self) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::CreatePair(PairCreateReq {
                surface: "mobile".to_owned(),
                ttl_secs: Some(300),
            }))?;
        if let DesktopLiveResult::Pair(record) = result {
            self.status_message = format!("Pair ticket: {}", record.ticket_code);
        }
        self.refresh_daemon();
        Ok(())
    }

    /// Revokes one paired device record via `srxd` (blocked in TV kiosk mode).
    pub fn revoke_pair(&mut self, device_id: String) -> Result<(), SurfaceError> {
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::RevokePair(PairRevokeReq {
                device_id: device_id.clone(),
            }))?;
        self.status_message = format!("Revoked pair {device_id}.");
        self.refresh_daemon();
        Ok(())
    }

    const T3_PROVIDERS: [&'static str; 7] = [
        "claude",
        "codex",
        "opencode",
        "cursor",
        "grok",
        "antigravity",
        "local",
    ];

    fn next_t3_provider(&self) -> &'static str {
        let cur = self
            .ag
            .active_thread_id
            .as_deref()
            .and_then(|id| self.ag.threads.iter().find(|t| t.id == id))
            .map(|t| t.provider.as_str())
            .unwrap_or(self.ag.settings_model.default_thread_provider.as_str());
        let idx = Self::T3_PROVIDERS
            .iter()
            .position(|&p| p == cur)
            .unwrap_or(0);
        Self::T3_PROVIDERS[(idx + 1) % Self::T3_PROVIDERS.len()]
    }

    /// Approves one newly paired device record via `srxd` (fail-closed in TV kiosk mode).
    pub fn approve_pair(&mut self, device_id: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let _ = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ApprovePairDevice(
                srx_proto::PairApproveReq {
                    device_id: device_id.clone(),
                    approve: true,
                    actor: "desktop-ui".to_owned(),
                },
            ))?;
        self.status_message = format!("Approved device {device_id}.");
        self.refresh_daemon();
        Ok(self.status_message.clone())
    }

    /// Creates a Thread Hub record via `srxd` when live or locally in offline mode.
    pub fn create_t3_thread(
        &mut self,
        title: String,
        provider: String,
        model: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let env_mode = if self.ag.settings_model.default_thread_env_mode == "local" {
            srx_proto::ThreadEnvMode::Local
        } else {
            srx_proto::ThreadEnvMode::Worktree
        };
        let thread = if self.shell.live_state().connected {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::CreateThread(
                    srx_proto::ThreadCreateReq {
                        title,
                        provider,
                        model,
                        env_mode,
                        worktree_id: self.selected_worktree.clone(),
                        branch: None,
                    },
                ))? {
                DesktopLiveResult::Thread(t) => t,
                _ => {
                    return Err(SurfaceError::Platform(
                        "unexpected thread create response".to_owned(),
                    ));
                }
            }
        } else {
            srx_proto::ThreadRecord {
                id: format!("thr-local-{}", self.ag.threads.len() + 1),
                title,
                provider,
                model,
                env_mode,
                worktree_id: self.selected_worktree.clone(),
                session_id: None,
                status: srx_proto::ThreadStatus::Active,
                turn_count: 0,
                queued_count: 0,
                created_ns: 0,
                updated_ns: 0,
            }
        };
        let id = thread.id.clone();
        self.status_message = format!(
            "Created thread {} [{}/{}].",
            thread.id, thread.provider, thread.model
        );
        if let Some(pos) = self.ag.threads.iter().position(|t| t.id == thread.id) {
            self.ag.threads[pos] = thread;
        } else {
            self.ag.threads.push(thread);
        }
        self.ag.active_thread_id = Some(id);
        Ok(self.status_message.clone())
    }

    /// Cycles the active thread's provider/model through the T3 Code provider roster.
    pub fn cycle_active_thread_provider(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let next_provider = self.next_t3_provider().to_owned();
        let Some(tid) = self.ag.active_thread_id.clone() else {
            self.ag.settings_model.default_thread_provider = next_provider.clone();
            self.status_message = format!("Default thread provider: {next_provider}.");
            return Ok(self.status_message.clone());
        };
        if self.shell.live_state().connected {
            if let DesktopLiveResult::Thread(updated) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::SwitchThreadModel(
                        srx_proto::ThreadSwitchModelReq {
                            thread_id: tid.clone(),
                            provider: next_provider.clone(),
                            model: "default".to_owned(),
                            reason: Some("gpui cycle".to_owned()),
                        },
                    ))?
                && let Some(pos) = self.ag.threads.iter().position(|t| t.id == updated.id)
            {
                self.ag.threads[pos] = updated;
            }
        } else if let Some(t) = self.ag.threads.iter_mut().find(|t| t.id == tid) {
            t.provider = next_provider.clone();
            t.model = "default".to_owned();
        }
        self.status_message = format!("Thread {tid} switched to {next_provider}/default.");
        Ok(self.status_message.clone())
    }

    /// Queues or steers a prompt into the active thread.
    pub fn queue_active_thread_prompt(
        &mut self,
        mode: srx_proto::ThreadQueueMode,
        prompt: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.ag.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        let item = if self.shell.live_state().connected {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::QueueThreadPrompt(
                    srx_proto::ThreadQueuePushReq {
                        thread_id: tid.clone(),
                        mode,
                        prompt,
                    },
                ))? {
                DesktopLiveResult::ThreadQueueItem(it) => it,
                _ => {
                    return Err(SurfaceError::Platform(
                        "unexpected thread queue response".to_owned(),
                    ));
                }
            }
        } else {
            srx_proto::ThreadQueueItem {
                id: format!("q-local-{}", self.ag.thread_queue.len() + 1),
                thread_id: tid.clone(),
                mode,
                prompt,
                delivered: false,
                created_ns: 0,
            }
        };
        self.ag.thread_queue.push(item);
        if let Some(t) = self.ag.threads.iter_mut().find(|t| t.id == tid) {
            t.queued_count = t.queued_count.saturating_add(1);
        }
        self.status_message = format!("Queued ({mode:?}) prompt on thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Hands off the active thread with secret scrubbing to `target_provider`.
    pub fn handoff_active_thread(
        &mut self,
        target_provider: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.ag.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::HandoffThread(
                    srx_proto::ThreadHandoffReq {
                        source_thread_id: tid.clone(),
                        target_provider: target_provider.clone(),
                        target_model: "default".to_owned(),
                        summary: None,
                        create_worktree: false,
                    },
                ))?;
            self.refresh_daemon();
        } else if let Some(t) = self.ag.threads.iter_mut().find(|t| t.id == tid) {
            t.provider = target_provider.clone();
            t.model = "default".to_owned();
        }
        self.status_message = format!("Handed off thread {tid} to {target_provider}.");
        Ok(self.status_message.clone())
    }

    /// Archives the active Thread Hub thread (`CMD_THREAD_ARCHIVE`).
    pub fn archive_active_thread(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.ag.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::ArchiveThread(
                    srx_proto::ThreadArchiveReq {
                        thread_id: tid.clone(),
                    },
                ))?;
            self.refresh_daemon();
        } else if let Some(t) = self.ag.threads.iter_mut().find(|t| t.id == tid) {
            t.status = srx_proto::ThreadStatus::Archived;
        }
        self.status_message = format!("Archived thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Records a turn checkpoint for the active thread.
    pub fn checkpoint_active_thread(&mut self, label: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.ag.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        let next_turn = self
            .ag
            .threads
            .iter()
            .find(|t| t.id == tid)
            .map_or(1, |t| t.turn_count.saturating_add(1));
        let cp = if self.shell.live_state().connected {
            match self
                .shell
                .dispatch_live_action(DesktopLiveAction::CreateCheckpoint(
                    srx_proto::ThreadCheckpointCreateReq {
                        thread_id: tid.clone(),
                        turn_index: next_turn,
                        label: Some(label),
                    },
                ))? {
                DesktopLiveResult::ThreadCheckpoint(c) => c,
                _ => {
                    return Err(SurfaceError::Platform(
                        "unexpected checkpoint response".to_owned(),
                    ));
                }
            }
        } else {
            srx_proto::ThreadCheckpointRecord {
                id: format!("cp-local-{}", self.ag.thread_checkpoints.len() + 1),
                thread_id: tid.clone(),
                turn_index: next_turn,
                label,
                tree_oid: "0000000000000000000000000000000000000000".to_owned(),
                diff_summary: String::new(),
                created_ns: 0,
                reverted: false,
            }
        };
        let cp_id = cp.id.clone();
        if let Some(t) = self.ag.threads.iter_mut().find(|t| t.id == tid) {
            t.turn_count = cp.turn_index;
        }
        self.ag.thread_checkpoints.push(cp);
        self.status_message = format!("Saved checkpoint {cp_id} for thread {tid}.");
        Ok(self.status_message.clone())
    }

    /// Reverts the active thread to its latest recorded checkpoint with optimistic tree guard.
    /// Reverts the active thread to a specific checkpoint (`expected_tree_oid`-guarded).
    pub fn revert_thread_checkpoint(
        &mut self,
        checkpoint_id: String,
        expected_tree_oid: String,
    ) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.ag.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        if self.shell.live_state().connected {
            let _ = self
                .shell
                .dispatch_live_action(DesktopLiveAction::RevertCheckpoint(
                    srx_proto::ThreadCheckpointRevertReq {
                        thread_id: tid.clone(),
                        checkpoint_id: checkpoint_id.clone(),
                        revert_files: true,
                        expected_tree_oid: Some(expected_tree_oid),
                    },
                ))?;
            self.refresh_daemon();
        }
        self.status_message = format!("Reverted thread {tid} to checkpoint {checkpoint_id}.");
        Ok(self.status_message.clone())
    }

    pub fn revert_latest_thread_checkpoint(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(tid) = self.ag.active_thread_id.clone() else {
            return Err(SurfaceError::Platform(
                "no active thread selected".to_owned(),
            ));
        };
        let Some(cp) = self
            .ag
            .thread_checkpoints
            .iter()
            .rev()
            .find(|c| c.thread_id == tid)
            .cloned()
        else {
            return Err(SurfaceError::Platform(
                "no checkpoints recorded for active thread".to_owned(),
            ));
        };
        self.revert_thread_checkpoint(cp.id, cp.tree_oid)
    }

    /// Commits staged changes in the selected worktree.
    pub fn commit_selected_worktree(&mut self, message: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(wt_id) = self.selected_worktree.clone() else {
            return Err(SurfaceError::Platform("no worktree selected".to_owned()));
        };
        if self.shell.live_state().connected
            && let DesktopLiveResult::WorktreeCommitted(resp) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::CommitWorktree(
                        srx_proto::WorktreeCommitReq {
                            worktree_id: wt_id.clone(),
                            message,
                            stage_all: true,
                        },
                    ))?
        {
            self.status_message = format!(
                "Committed {} on {} ({}).",
                resp.commit_oid, resp.branch, resp.summary
            );
            return Ok(self.status_message.clone());
        }
        self.status_message = format!("Commit staged for worktree {wt_id} (offline preview).");
        Ok(self.status_message.clone())
    }

    /// Pushes the selected worktree branch when policy allows non-air-gap egress.
    pub fn push_selected_worktree(&mut self, remote: String) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if matches!(
            self.shell.live_state().egress_tier,
            None | Some(srx_proto::EgressTier::AirgapLocal)
        ) {
            self.status_message = "Worktree push blocked in AirgapLocal mode.".to_owned();
            return Err(SurfaceError::Platform(self.status_message.clone()));
        }
        let Some(wt_id) = self.selected_worktree.clone() else {
            return Err(SurfaceError::Platform("no worktree selected".to_owned()));
        };
        if self.shell.live_state().connected
            && let DesktopLiveResult::WorktreePushed(resp) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::PushWorktree(
                        srx_proto::WorktreePushReq {
                            worktree_id: wt_id.clone(),
                            remote: Some(remote.clone()),
                            set_upstream: false,
                            approval_actor: Some("desktop-operator".to_owned()),
                        },
                    ))?
        {
            self.status_message = format!(
                "Pushed {} to {} ({}).",
                resp.branch, resp.remote, resp.message
            );
            return Ok(self.status_message.clone());
        }
        self.status_message =
            format!("Push unavailable for worktree {wt_id} to {remote} (offline).");
        Err(SurfaceError::Platform(self.status_message.clone()))
    }

    /// Drafts an offline pull request summary for the selected worktree.
    pub fn draft_selected_worktree_pr(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(wt_id) = self.selected_worktree.clone() else {
            return Err(SurfaceError::Platform("no worktree selected".to_owned()));
        };
        let base_branch = self.ag.settings_model.default_pr_base_branch.clone();
        if self.shell.live_state().connected
            && let DesktopLiveResult::WorktreePrDraft(draft) =
                self.shell
                    .dispatch_live_action(DesktopLiveAction::DraftWorktreePr(
                        srx_proto::WorktreePrDraftReq {
                            worktree_id: wt_id.clone(),
                            base_branch: Some(base_branch.clone()),
                            title: None,
                        },
                    ))?
        {
            self.status_message = format!("Drafted PR: {} ({}).", draft.title, draft.head_branch);
            self.ag.last_pr_draft = Some(draft);
            return Ok(self.status_message.clone());
        }
        let draft = srx_proto::WorktreePrDraftResp {
            worktree_id: wt_id.clone(),
            head_branch: wt_id,
            base_branch,
            title: "Draft PR (offline preview)".to_owned(),
            body_markdown: "Connect to srxd to compute live diff summary.".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
        };
        self.status_message = format!("Drafted PR: {}.", draft.title);
        self.ag.last_pr_draft = Some(draft);
        Ok(self.status_message.clone())
    }

    /// Persists the current desktop settings (including T3 Code controls) to `srxd`.
    pub fn persist_settings_to_daemon(&mut self) {
        if self.shell.is_kiosk_tv() || !self.shell.live_state().connected {
            return;
        }
        let req = self
            .ag
            .to_settings_update_req(self.shell.workspace_trusted());
        match self
            .shell
            .dispatch_live_action(DesktopLiveAction::SettingsUpdate(req))
        {
            Ok(DesktopLiveResult::Settings(dto)) => {
                self.ag.apply_settings_dto(&dto);
            }
            Ok(_) => {}
            Err(e) => {
                self.status_message = format!("Settings save failed: {e}");
            }
        }
    }

    /// Runs a dry-run `PLAN_PROPOSE` RPC and stages the returned proposal for review.
    pub fn propose_plan_dry_run(&mut self, topic: String) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                topic,
                epic: None,
                budget_micro_usd: None,
                max_rounds: None,
                dry_run: true,
                council: false,
                batch: None,
            }))?;
        if let DesktopLiveResult::PlanProposal(resp) = result {
            self.status_message = format!(
                "Proposal staged: {} entry(s), valid={}.",
                resp.batch.entries.len(),
                resp.valid
            );
        }
        Ok(())
    }

    /// Applies the active proposal review batch against `srxd` (blocked in TV kiosk mode).
    pub fn apply_active_proposal(&mut self) -> Result<(), SurfaceError> {
        match self.shell.apply_active_proposal(None)? {
            PlanProposalApplyResponse::Applied { applied_count, .. } => {
                self.status_message = format!("Applied {applied_count} proposal entry(s).");
                self.refresh_daemon();
            }
            PlanProposalApplyResponse::Conflict { conflicts } => {
                self.status_message = format!("Proposal conflict: {} issue(s).", conflicts.len());
            }
        }
        Ok(())
    }

    /// Toggles selection for one proposal checklist entry and updates status feedback.
    pub fn toggle_proposal_entry(&mut self, index: usize) -> bool {
        let Some(review) = self.shell.proposal_review.as_mut() else {
            return false;
        };
        let state = review.toggle_entry(index);
        self.status_message = format!(
            "Proposal selection: {}/{}.",
            review.selected_count(),
            review.total_count()
        );
        state
    }

    /// Selects every entry in the active proposal checklist.
    pub fn select_all_proposal_entries(&mut self) {
        if let Some(review) = self.shell.proposal_review.as_mut() {
            review.select_all();
            self.status_message = format!(
                "Proposal selection: {}/{}.",
                review.selected_count(),
                review.total_count()
            );
        }
    }

    /// Clears selection on every entry in the active proposal checklist.
    pub fn clear_all_proposal_entries(&mut self) {
        if let Some(review) = self.shell.proposal_review.as_mut() {
            review.clear_all();
            self.status_message = format!("Proposal selection: 0/{}.", review.total_count());
        }
    }

    /// Discards the currently open proposal review batch.
    pub fn discard_active_proposal(&mut self) {
        self.shell.discard_proposal_review();
        self.status_message = "Discarded active proposal.".to_owned();
    }

    /// Runs a read-only offline `/map` query against `srxd`.
    pub fn query_workspace_map(&mut self, query: String) -> Result<(), SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::QueryMap(MapRpcRequest {
                query,
                max_depth: 3,
            }))?;
        if let DesktopLiveResult::Map(resp) = result {
            self.status_message = format!(
                "Map scanned {} files ({} nodes, {}).",
                resp.total_scanned,
                resp.nodes.len(),
                resp.completeness
            );
            self.last_map = Some(resp);
        }
        Ok(())
    }

    /// Applies polled swarm push events, deduplicating replays and auto-refreshing `plan/`.
    pub fn apply_polled_swarm_events(&mut self, events: Vec<SwarmPushEvent>) -> usize {
        let mut new_count = 0usize;
        let mut saw_plan_event = false;
        for ev in events {
            let is_plan = ev.kind.starts_with("plan_");
            if self.shell.apply_swarm_push(ev) {
                new_count = new_count.saturating_add(1);
                if is_plan {
                    saw_plan_event = true;
                }
            }
        }
        if saw_plan_event {
            let _ = self.load_plan_graph();
        }
        if new_count > 0 {
            self.status_message = if saw_plan_event {
                format!("Synced roadmap from live plan event ({new_count} new).")
            } else {
                format!(
                    "Received {new_count} swarm push event(s) (buffered={}).",
                    self.shell.swarm_events.len()
                )
            };
        }
        new_count
    }

    /// Subscribes read-only to live `SWARM_EVENT_PUSH` updates from `srxd`.
    pub fn poll_swarm_events(&mut self, max_events: u32) -> Result<usize, SurfaceError> {
        let req = SwarmEventSubscribeRequest {
            run_id: None,
            max_events: max_events.clamp(1, 64),
        };
        match self
            .shell
            .dispatch_live_action(DesktopLiveAction::SubscribeSwarmEvents(req))?
        {
            DesktopLiveResult::SwarmEvents(events) => Ok(self.apply_polled_swarm_events(events)),
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Parses and dispatches a `FF-135`/`FF-136` swarm slash command over live `srxd` IPC.
    pub fn dispatch_swarm_slash(&mut self, command_line: &str) -> Result<String, SurfaceError> {
        if command_line.trim() == "/plan-review" {
            return self
                .shell
                .proposal_review
                .as_ref()
                .ok_or_else(|| SurfaceError::Platform("no active proposal review".to_owned()))
                .map(|r| r.render_diff_summary());
        }
        let Some(env) = parse_swarm_slash_command(command_line, None)? else {
            return Err(SurfaceError::Platform(
                "unrecognized swarm slash command".to_owned(),
            ));
        };
        match env.command {
            SwarmSlashCommand::Hyperplan | SwarmSlashCommand::Brainstorm => {
                let topic = if env.args.topic.trim().is_empty() {
                    "desktop-plan".to_owned()
                } else {
                    env.args.topic
                };
                let result = self
                    .shell
                    .dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                        topic,
                        epic: env.args.epic,
                        budget_micro_usd: env.args.budget_micro_usd,
                        max_rounds: env.args.max_rounds,
                        dry_run: env.args.dry_run,
                        council: env.args.council,
                        batch: None,
                    }))?;
                match result {
                    DesktopLiveResult::PlanProposal(resp) => {
                        let summary = format!(
                            "Proposal staged: {} entry(s), valid={}, council={}.",
                            resp.batch.entries.len(),
                            resp.valid,
                            env.args.council
                        );
                        self.status_message = summary.clone();
                        Ok(summary)
                    }
                    _ => Err(SurfaceError::Platform(
                        "unexpected daemon response".to_owned(),
                    )),
                }
            }
            SwarmSlashCommand::Map | SwarmSlashCommand::Scout => {
                self.query_workspace_map(env.args.topic)?;
                Ok(self.status_message.clone())
            }
            SwarmSlashCommand::PlanReview => {
                let review = self.shell.proposal_review.as_ref().ok_or_else(|| {
                    SurfaceError::Platform("no active proposal review".to_owned())
                })?;
                Ok(review.render_diff_summary())
            }
            SwarmSlashCommand::Work => {
                let epic_key = env.args.epic.unwrap_or_else(|| "e-desktop".to_owned());
                let task_key = if env.args.topic.trim().is_empty() {
                    "t-work".to_owned()
                } else {
                    env.args.topic
                };
                let verify_cmd = env
                    .args
                    .verify_cmd
                    .unwrap_or_else(|| "cargo test".to_owned());
                let result = self
                    .shell
                    .dispatch_live_action(DesktopLiveAction::DispatchWork(WorkDispatchRequest {
                        manifest: WorkDispatchManifest {
                            epic_key: epic_key.clone(),
                            tasks: vec![WorkTaskSpec {
                                key: task_key,
                                depends_on: Vec::new(),
                                owned_globs: Vec::new(),
                                verify_cmd,
                            }],
                            max_concurrency: 1,
                            budget_micro_usd: env.args.budget_micro_usd.unwrap_or(500_000),
                        },
                        dry_run: env.args.dry_run,
                        preset: env.args.preset,
                    }))?;
                match result {
                    DesktopLiveResult::WorkDispatched(resp) => {
                        let summary = format!(
                            "Work dispatched: epic={}, valid={}, waves={}, cap={}, dry_run={}.",
                            epic_key,
                            resp.valid,
                            resp.waves.len(),
                            resp.concurrency_cap,
                            resp.dry_run
                        );
                        self.last_work_dispatch = Some(resp);
                        self.status_message = summary.clone();
                        Ok(summary)
                    }
                    _ => Err(SurfaceError::Platform(
                        "unexpected daemon response".to_owned(),
                    )),
                }
            }
            SwarmSlashCommand::Loop => {
                let task_key = if env.args.topic.trim().is_empty() {
                    "t-loop".to_owned()
                } else {
                    env.args.topic
                };
                let result = self
                    .shell
                    .dispatch_live_action(DesktopLiveAction::StartLoop(LoopStartRequest {
                        task_key,
                        config: LoopConfigDto {
                            verify_cmd: env.args.verify_cmd.unwrap_or_default(),
                            max_generations: env.args.max_rounds.unwrap_or(10),
                            max_attempts_per_generation: 3,
                            max_stalls: 3,
                            task_usd_cap_micros: env.args.budget_micro_usd.unwrap_or(500_000),
                        },
                        dry_run: env.args.dry_run,
                        preset: env.args.preset,
                    }))?;
                match result {
                    DesktopLiveResult::LoopStarted(resp) => {
                        let summary = format!(
                            "Loop started: task={}, accepted={}, gen={}/{}, dry_run={}.",
                            resp.task_key,
                            resp.accepted,
                            resp.generation,
                            resp.max_generations,
                            resp.dry_run
                        );
                        self.last_loop_start = Some(resp);
                        self.status_message = summary.clone();
                        Ok(summary)
                    }
                    _ => Err(SurfaceError::Platform(
                        "unexpected daemon response".to_owned(),
                    )),
                }
            }
        }
    }

    /// Drafts and scrubs a `/report` diagnostic payload (`K-INV-12`, `INV-SURF-10`).
    pub fn draft_sanitized_report(
        &mut self,
        title: String,
        body: String,
        repo_root: &str,
        home_dir: &str,
    ) -> Result<ReportValidationResult, SurfaceError> {
        let mut draft = ReportDraft {
            schema_version: ProtoVersion::CURRENT,
            kind: ReportKind::Bug,
            surface: if self.shell.is_kiosk_tv() {
                SurfaceKind::TvKiosk
            } else {
                SurfaceKind::DesktopGui
            },
            symptom_kind: Some(ReportSymptomKind::WrongResult),
            title,
            rendered_body: body,
            crate_scope: Some("srx-ui".to_owned()),
            labels: vec!["ui".to_owned()],
        };
        let validation = self
            .shell
            .prepare_report_draft(&mut draft, repo_root, home_dir)?;
        let mut hex = String::with_capacity(64);
        for b in validation.body_sha256.0 {
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.status_message = format!("Report drafted (sha256={}).", &hex[..12]);
        self.active_report_draft = Some(draft);
        self.active_report_validation = Some(validation.clone());
        Ok(validation)
    }

    /// Clears the active `/report` diagnostic draft and validation preview.
    pub fn clear_report_draft(&mut self) {
        self.active_report_draft = None;
        self.active_report_validation = None;
        self.status_message = "Cleared report draft.".to_owned();
    }

    /// Flushes scrubbed `.srxcap` telemetry metadata into `dir/desktop.srxcap`.
    pub fn export_srxcap_snapshot(
        &mut self,
        dir: &Path,
    ) -> Result<SrxCapWriteReport, SurfaceError> {
        let report = self.shell.flush_telemetry(dir, "desktop.srxcap")?;
        self.status_message = format!(
            "Exported .srxcap ({} B, pruned={}).",
            report.bytes_written, report.pruned_files
        );
        Ok(report)
    }

    /// Queries read-only status from `srx-index`, `srx-verify`, and `srx-relay` via `srxd`.
    /// Toggles the peer `MainStage` Outliner view without mutating `WorkspaceMode`.
    pub fn toggle_outliner_view(&mut self) {
        self.outliner.active = !self.outliner.active;
        if self.outliner.active && self.outliner.active_rel_path.is_empty() {
            self.open_journal_view();
        } else {
            self.mark_region_dirty(PartRegion::MainStage);
        }
    }

    /// Activates the peer `MainStage` Outliner view on the daily journal buffer.
    pub fn open_journal_view(&mut self) {
        self.outliner.active = true;
        if self.outliner.active_rel_path.is_empty() {
            self.outliner.load_document(
                "journals/today.md",
                "- Today\n  - Use Cmd+Shift+J to toggle the peer Outliner view.\n",
            );
        }
        self.mark_region_dirty(PartRegion::MainStage);
    }

    /// Applies an Outliner graph or patch RPC result onto [`Self::outliner`].
    pub fn apply_outliner_live_result(&mut self, result: DesktopLiveResult) -> bool {
        match result {
            DesktopLiveResult::GraphStatus(resp) => {
                self.outliner.graph_status = Some(resp);
                true
            }
            DesktopLiveResult::GraphBacklinks(resp) => {
                self.outliner.backlinks = resp.hits;
                true
            }
            DesktopLiveResult::GraphNeighbors(resp) => {
                let center = self.outliner.active_slug.clone();
                self.outliner.neighbors =
                    Some(srx_kit::NeighborTreeModel::from_proto(&resp, center, 2));
                true
            }
            DesktopLiveResult::GraphQuery(resp) => {
                self.outliner
                    .cache_query_result(resp.graph_rev, String::new(), resp);
                true
            }
            DesktopLiveResult::OutlinerPatchFile(resp) => {
                if resp.conflict {
                    self.outliner.conflict_banner = resp.diagnostic;
                } else if let Some(diag) = resp.diagnostic {
                    self.outliner.auto_save_paused_reason = Some(diag);
                } else {
                    self.outliner.source_blake3 = resp.new_blake3;
                    self.outliner.conflict_banner = None;
                    self.outliner.auto_save_paused_reason = None;
                }
                true
            }
            DesktopLiveResult::GraphReindexPath(_)
            | DesktopLiveResult::GraphPageList(_)
            | DesktopLiveResult::GraphResolveRef(_) => true,
            _ => false,
        }
    }

    pub fn refresh_worker_diagnostics(&mut self) -> Result<(), SurfaceError> {
        let index = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::IndexStatus)?
        {
            DesktopLiveResult::IndexStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let verify = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::VerifyStatus)?
        {
            DesktopLiveResult::VerifyStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let relay = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::RelayStatus)?
        {
            DesktopLiveResult::RelayStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let mcp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpStatus)?
        {
            DesktopLiveResult::McpStatus(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "Workers: index={} chunks, verify_found={}, relay_paired={}, mcp={}/{}.",
            index.chunks,
            verify.worker_found,
            relay.paired_devices,
            mcp.healthy_count,
            mcp.server_count
        );
        self.last_index_status = Some(index);
        self.last_verify_status = Some(verify);
        self.last_relay_status = Some(relay);
        self.last_mcp_status = Some(mcp);
        if let Ok(DesktopLiveResult::McpGrantsList(list)) = self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpGrantsList(McpGrantsListReq::default()))
        {
            self.last_mcp_grants = list.grants.into_iter().map(scrub_mcp_grant_dto).collect();
        }
        Ok(())
    }

    /// Queries active per-session MCP tool grants via `srxd` (allowed in TV kiosk mode).
    pub fn refresh_mcp_grants(
        &mut self,
        session_id: Option<String>,
        server_id: Option<String>,
    ) -> Result<McpGrantsListResp, SurfaceError> {
        let mut resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpGrantsList(McpGrantsListReq {
                session_id,
                server_id,
            }))? {
            DesktopLiveResult::McpGrantsList(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        resp.grants = resp.grants.into_iter().map(scrub_mcp_grant_dto).collect();
        self.last_mcp_grants = resp.grants.clone();
        self.status_message = format!("MCP grants loaded: {}.", self.last_mcp_grants.len());
        Ok(resp)
    }

    /// Creates or refreshes an explicit per-session MCP tool grant (blocked in TV kiosk mode).
    pub fn grant_mcp_tool(&mut self, req: McpGrantReq) -> Result<McpGrantDto, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let grant = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpGrant(req))?
        {
            DesktopLiveResult::McpGrant(g) => scrub_mcp_grant_dto(g),
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let _ = self.refresh_mcp_grants(None, None);
        self.status_message = format!(
            "MCP grant: {}/{} for session={} (max_risk={:?}).",
            grant.server_id, grant.tool_name, grant.session_id, grant.max_risk
        );
        Ok(grant)
    }

    /// Revokes matching per-session MCP tool grants (blocked in TV kiosk mode).
    pub fn revoke_mcp_tool(&mut self, req: McpRevokeReq) -> Result<McpRevokeResp, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpRevoke(req))?
        {
            DesktopLiveResult::McpRevoke(r) => r,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        let _ = self.refresh_mcp_grants(None, None);
        self.status_message = format!(
            "MCP revoke: revoked={} remaining={}.",
            resp.revoked_count, resp.remaining_grants
        );
        Ok(resp)
    }

    /// Calls a granted MCP tool through Cedar policy enforcement (blocked in TV kiosk mode).
    pub fn call_mcp_tool(&mut self, req: McpCallReq) -> Result<McpCallResp, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpCall(req))?
        {
            DesktopLiveResult::McpCall(r) => scrub_mcp_call_resp(r),
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "MCP call ok={} {}/{} verdict={} redacted={} ({} ms).",
            resp.ok,
            resp.server_id,
            resp.tool_name,
            resp.policy_verdict,
            resp.redacted_secrets,
            resp.elapsed_ms
        );
        self.last_mcp_call = Some(resp.clone());
        Ok(resp)
    }

    /// Runs live pinned stdio MCP handshakes via `srxd` (denied in TV kiosk mode).
    pub fn run_mcp_probe(
        &mut self,
        server_id: Option<String>,
    ) -> Result<McpProbeResp, SurfaceError> {
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::McpProbe(McpProbeReq { server_id }))?
        {
            DesktopLiveResult::McpProbe(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "MCP probe: ok={} ({}/{} healthy, {} tools, {} ms)",
            resp.ok, resp.healthy_count, resp.probed_count, resp.total_tools, resp.elapsed_ms
        );
        self.last_mcp_probe = Some(resp.clone());
        self.last_mcp_status = Some(McpStatusResp {
            protocol_version: resp.protocol_version.clone(),
            server_count: u32::try_from(resp.servers.len()).unwrap_or(u32::MAX),
            healthy_count: resp.healthy_count,
            total_tools: resp.total_tools,
            servers: resp.servers.clone(),
            tools: resp.tools.clone(),
            last_diagnostic: Some(resp.summary.clone()),
        });
        Ok(resp)
    }

    /// Runs the read-only `srx-verify` self-test RPC via `srxd`.
    pub fn run_verify_self_test(&mut self) -> Result<VerifySelfTestResp, SurfaceError> {
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::VerifySelfTest)?
        {
            DesktopLiveResult::VerifySelfTest(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "Verify self-test: ok={} ({} ms) {}",
            resp.ok, resp.elapsed_ms, resp.summary
        );
        self.last_verify_self_test = Some(resp.clone());
        Ok(resp)
    }

    /// Runs the read-only `srx-relay` probe RPC via `srxd`.
    pub fn run_relay_probe(&mut self) -> Result<RelayProbeResp, SurfaceError> {
        let resp = match self
            .shell
            .dispatch_live_action(DesktopLiveAction::RelayProbe)?
        {
            DesktopLiveResult::RelayProbe(resp) => resp,
            _ => {
                return Err(SurfaceError::Platform(
                    "unexpected daemon response".to_owned(),
                ));
            }
        };
        self.status_message = format!(
            "Relay probe: ok={} tier={:?} {}",
            resp.ok, resp.egress_tier, resp.summary
        );
        self.last_relay_probe = Some(resp.clone());
        Ok(resp)
    }

    /// Rescans the bound workspace directory and updates the status footer.
    pub fn rescan_workspace(&mut self) -> Result<usize, SurfaceError> {
        let count = self.workspace.rescan()?;
        self.status_message = format!("Scanned {count} workspace files.");
        Ok(count)
    }

    /// Updates the fuzzy quick-open query used in the sidebar and Editor tab.
    pub fn set_quick_open_query(&mut self, query: String) {
        self.workspace.quick_open_query = query;
    }

    /// Activates an interactive keyboard input target (mutations blocked on TV kiosks).
    pub fn focus_input(&mut self, target: InputTarget) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv()
            && matches!(
                target,
                InputTarget::EditorLine
                    | InputTarget::EditorCanvas
                    | InputTarget::SessionCommand
                    | InputTarget::TerminalLive
                    | InputTarget::ChatComposer
                    | InputTarget::InlineCommand
                    | InputTarget::SchedulePrompt
                    | InputTarget::ScheduleCron
            )
        {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.active_input = target;
        if target == InputTarget::EditorLine
            && let Some(doc) = &self.workspace.active_doc
        {
            let line_idx = doc.cursor_line;
            self.editor_line_buf = doc
                .visible_lines(line_idx, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
        }
        Ok(())
    }

    /// Selects a 0-based line in the active editor document and loads it into `editor_line_buf`.
    pub fn select_editor_line(&mut self, line_idx: usize) -> Result<(), SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let clamped = line_idx.min(doc.line_count().saturating_sub(1));
        doc.cursor_line = clamped;
        if let Some(vis) = doc.folds.buffer_to_visible_line(clamped as u64) {
            self.code_scroll
                .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
        }
        let line_text = doc
            .visible_lines(clamped, 1)
            .into_iter()
            .next()
            .map(|(_, text)| text)
            .unwrap_or_default();
        self.editor_line_buf = line_text;
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::EditorLine;
        }
        self.status_message = format!("Line {} selected in {}.", clamped + 1, doc.rel_path);
        Ok(())
    }

    /// Applies `editor_line_buf` onto the active cursor line and keeps buffer dirty state current.
    pub fn commit_editor_line(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let line_text = self.editor_line_buf.clone();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let line_idx = doc.cursor_line;
        if line_idx < doc.line_count() {
            doc.replace_line(line_idx, &line_text, kiosk)?;
        } else {
            doc.append_line(&line_text, kiosk)?;
        }
        self.status_message = format!(
            "Updated {}:{} (rev {}).",
            doc.rel_path,
            line_idx + 1,
            doc.rev()
        );
        let rel_for_delta = doc.rel_path.clone();
        self.refresh_active_code_lenses();
        let _ = self.zed_collab.on_local_edit();
        let author = UiDeltaAuthor::Human("local-user".to_owned());
        let _ = self.zed_delta.record_edit_op(
            author.clone(),
            &rel_for_delta,
            line_idx + 1,
            line_idx + 1,
            0,
            "Edited line",
            kiosk,
        );
        self.sync_delta_record_op(
            &author,
            &rel_for_delta,
            line_idx + 1,
            line_idx + 1,
            0,
            "Edited line",
        );
        Ok(())
    }

    /// Toggles a DAP line breakpoint at `rel_path:line_1based` (creates one if absent).
    pub fn toggle_breakpoint_at_line(
        &mut self,
        rel_path: &str,
        line_1based: usize,
    ) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let existing_id = self
            .zed_dap
            .breakpoints()
            .iter()
            .find(|bp| bp.rel_path == rel_path && bp.line_1based == line_1based)
            .map(|bp| bp.id);
        if let Some(id) = existing_id {
            let enabled = self.zed_dap.toggle_breakpoint(id, false)?;
            self.status_message = if enabled {
                format!("Enabled breakpoint at {rel_path}:{line_1based}.")
            } else {
                format!("Disabled breakpoint at {rel_path}:{line_1based}.")
            };
            Ok(enabled)
        } else {
            let _ = self.zed_dap.add_breakpoint(
                rel_path,
                line_1based,
                DapBreakpointKind::Line,
                false,
            )?;
            self.status_message = format!("Added breakpoint at {rel_path}:{line_1based}.");
            Ok(true)
        }
    }

    /// Opens the top fuzzy-matched file for the current Jump Anywhere query.
    pub fn submit_quick_open(&mut self) -> Result<(), SurfaceError> {
        let query = self.workspace.quick_open_query.clone();
        if query.contains(':') || query.contains('@') || query.contains('#') {
            self.run_compound_goto(&query)?;
            self.active_input = InputTarget::None;
            return Ok(());
        }
        let Some((entry, _)) = self.workspace.quick_open_results(1).into_iter().next() else {
            self.status_message = "No matching file for quick-open query.".to_owned();
            return Ok(());
        };
        let rel = entry.rel_path;
        self.open_workspace_file(&rel)?;
        self.active_input = InputTarget::None;
        Ok(())
    }

    /// Sends `session_input_buf` followed by newline to the selected PTY session and clears the buffer.
    pub fn submit_session_command(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let cmd = std::mem::take(&mut self.session_input_buf);
        self.send_session_input(format!("{cmd}\n"))
    }

    /// Runs bounded two-pass search across the bound workspace root.
    pub fn run_workspace_search(&mut self) -> Result<usize, SurfaceError> {
        let count = self.workspace.search_workspace()?;
        let files = self.workspace.workspace_search_stats.files_scanned;
        let trunc = if self.workspace.workspace_search_truncated {
            " (truncated)"
        } else {
            ""
        };
        self.status_message = format!("Found {count} matches in {files} files{trunc}.");
        Ok(count)
    }

    /// Toggles case sensitivity for workspace search and reruns non-empty queries.
    pub fn toggle_workspace_search_case(&mut self) -> bool {
        let next = !self.workspace.workspace_search_case_sensitive;
        self.workspace.workspace_search_case_sensitive = next;
        if !self.workspace.workspace_search_query.is_empty() {
            let res = self.run_workspace_search().map(|_| ());
            self.apply_action_status(res);
        } else {
            self.status_message = if next {
                "Workspace search: case sensitive.".to_owned()
            } else {
                "Workspace search: case insensitive.".to_owned()
            };
        }
        next
    }

    /// Opens a workspace search hit in the `Editor` tab and selects its line.
    pub fn open_workspace_search_hit(&mut self, index: usize) -> Result<(), SurfaceError> {
        let Some(hit) = self.workspace.workspace_search_matches.get(index) else {
            return Err(SurfaceError::Platform(
                "workspace search hit index out of range".to_owned(),
            ));
        };
        let rel_path = hit.rel_path.clone();
        let line_1based = usize::try_from(hit.line).unwrap_or(1);
        self.open_workspace_file(&rel_path)?;
        self.active_tab = DesktopTab::Editor;
        let target_line = line_1based.saturating_sub(1);
        self.select_editor_line(target_line)?;
        let max_start = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.line_count().saturating_sub(1))
            .unwrap_or(0);
        self.workspace.editor_scroll_line = target_line
            .saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2)
            .min(max_start);
        if self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::None;
        }
        self.status_message = format!("Opened {rel_path}:{line_1based}.");
        Ok(())
    }

    /// Searches the active editor document and jumps to the next match.
    pub fn submit_editor_find(&mut self) -> Result<usize, SurfaceError> {
        let query = self.editor_find_buf.clone();
        let needs_search = match &self.workspace.active_doc {
            Some(doc) => {
                doc.search_query != query || (doc.search_matches.is_empty() && !query.is_empty())
            }
            None => {
                return Err(SurfaceError::Platform(
                    "no active editor document".to_owned(),
                ));
            }
        };
        if needs_search {
            self.search_active_document(&query);
            self.workspace.active_find_index = 0;
        }
        let total = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len())
            .unwrap_or(0);
        if total == 0 {
            self.status_message = format!("No matches for '{query}'.");
            return Ok(0);
        }
        if let Some(line_idx) = self.workspace.jump_to_next_doc_match()
            && let Some(doc) = &self.workspace.active_doc
        {
            self.editor_line_buf = doc
                .visible_lines(line_idx, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
            let shown_idx = if self.workspace.active_find_index == 0 {
                total
            } else {
                self.workspace.active_find_index
            };
            self.status_message = format!(
                "Match {shown_idx}/{total} at line {} in {}.",
                line_idx + 1,
                doc.rel_path
            );
        }
        Ok(total)
    }

    fn active_input_buf_mut(&mut self) -> Option<&mut String> {
        match self.active_input {
            InputTarget::None | InputTarget::TerminalLive | InputTarget::EditorCanvas => None,
            InputTarget::QuickOpen => Some(&mut self.workspace.quick_open_query),
            InputTarget::WorkspaceSearch => Some(&mut self.workspace.workspace_search_query),
            InputTarget::EditorFind => Some(&mut self.editor_find_buf),
            InputTarget::EditorLine => Some(&mut self.editor_line_buf),
            InputTarget::SessionCommand => Some(&mut self.session_input_buf),
            InputTarget::ChatComposer => Some(&mut self.ag.chat_composer.input),
            InputTarget::InlineCommand => Some(&mut self.ag.inline_cmd_prompt),
            InputTarget::BrowserUrl => Some(&mut self.ag.browser_url),
            InputTarget::SettingsSearch => Some(&mut self.ag.settings_search),
            InputTarget::SchedulePrompt => Some(&mut self.ag.schedule_prompt),
            InputTarget::ScheduleCron => Some(&mut self.ag.schedule_cron),
            InputTarget::OcSessionSearch => Some(&mut self.oc.session_query),
            InputTarget::OcTimelineFind => Some(&mut self.oc.timeline_find),
        }
    }

    pub(crate) fn refresh_active_code_lenses(&mut self) {
        let Some(doc) = &self.workspace.active_doc else {
            self.ag.code_lenses.clear();
            return;
        };
        let ext = doc
            .rel_path
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_owned();
        let text = doc
            .buffer
            .slice_utf8(srx_proto::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        self.ag.refresh_code_lenses(&text, &ext);
    }

    pub(crate) fn open_inline_command_prompt(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = &self.workspace.active_doc else {
            self.status_message = "Open a file before using Cmd+I.".to_owned();
            return;
        };
        let offset = doc
            .buffer
            .line_byte_range(doc.cursor_line as u64)
            .map_or(srx_proto::ByteOffset(0), |r| r.start);
        let rev = doc.buffer.rev();
        let mut session = srx_editor::InlineCommandSession::open_at_cursor(offset, rev, "");
        session.capture_span_anchor(&doc.buffer, &doc.rel_path);
        self.ag.inline_command = Some(session);
        self.ag.inline_cmd_prompt.clear();
        self.active_input = InputTarget::InlineCommand;
        self.status_message = "Cmd+I active. Type edit prompt and press Enter.".to_owned();
    }

    pub(crate) fn submit_inline_command(&mut self) {
        let prompt = self.ag.inline_cmd_prompt.trim().to_owned();
        self.active_input = InputTarget::None;
        if self.shell.is_kiosk_tv() {
            self.ag.inline_command = None;
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        if prompt.is_empty() {
            self.ag.inline_command = None;
            self.status_message = "Cmd+I canceled (empty prompt).".to_owned();
            return;
        }
        let Some(doc) = &self.workspace.active_doc else {
            self.ag.inline_command = None;
            self.status_message = "No active document for Cmd+I.".to_owned();
            return;
        };
        let Some(session) = self.ag.inline_command.as_mut() else {
            self.status_message = "No active Cmd+I session.".to_owned();
            return;
        };
        session.prompt = prompt.clone();
        let file_path = doc.rel_path.clone();
        let base_rev = doc.buffer.rev().0;
        let line_start = u32::try_from(doc.cursor_line.saturating_add(1)).unwrap_or(u32::MAX);
        let line_end = line_start;
        let full_text = doc
            .buffer
            .slice_utf8(srx_proto::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        let mut context_window = String::new();
        for ch in full_text.chars() {
            if context_window.len().saturating_add(ch.len_utf8())
                > srx_proto::MAX_INLINE_EDIT_CONTEXT_BYTES
            {
                break;
            }
            context_window.push(ch);
        }
        let matcher = srx_policy::LinearSecretMatcher::default();
        let (redacted_prompt, p_cnt) = srx_policy::SecretMatcher::redact(&matcher, &prompt);
        let (redacted_ctx, c_cnt) = srx_policy::SecretMatcher::redact(&matcher, &context_window);
        let redacted_total = p_cnt.saturating_add(c_cnt);
        let context_blake3_hex = blake3::hash(redacted_ctx.as_bytes()).to_hex().to_string();

        let Some(sd) = self.shell.daemon_state_dir() else {
            session.fail("Inline edits require a running Sharbh daemon.");
            self.status_message =
                "Cmd+I unavailable offline: start the Sharbh daemon to run inline edits."
                    .to_owned();
            return;
        };

        let req = srx_proto::InlineEditStartReq {
            file_path,
            base_rev,
            line_start,
            line_end,
            context_window: redacted_ctx,
            context_blake3_hex,
            prompt: redacted_prompt,
            provenance: srx_proto::InlineEditProvenanceKind::HumanApproved,
        };
        match crate::daemon::DesktopDaemonClient::new(sd).start_inline_edit(&req) {
            Ok(resp) if resp.accepted => {
                let change_id = resp.change_id;
                let total_redacted = redacted_total.saturating_add(resp.redacted_count);
                session
                    .begin_streaming(change_id.clone(), srx_editor::InlineEditSource::HumanInline);
                if total_redacted > 0 {
                    self.status_message = format!(
                        "Cmd+I streaming ({change_id}, {total_redacted} secret(s) redacted)."
                    );
                } else {
                    self.status_message = format!(
                        "Cmd+I streaming ({change_id}, audit {}).",
                        resp.audit_event_id
                    );
                }
            }
            Ok(resp) => {
                let reason = resp
                    .deny_reason
                    .unwrap_or_else(|| "Inline edit requires approval.".to_owned());
                session.mark_awaiting_approval(reason.clone());
                self.status_message = format!("Cmd+I awaiting approval: {reason}");
            }
            Err(err) => {
                let msg = err.to_string();
                session.fail(msg.clone());
                self.status_message = format!("Cmd+I failed: {msg}");
            }
        }
    }

    /// Stages a deterministic LSP quick-fix proposal using BLAKE3 span re-anchoring.
    pub fn stage_deterministic_inline_quickfix(
        &mut self,
        prompt: impl Into<String>,
        replacement: String,
    ) -> Result<usize, String> {
        if self.shell.is_kiosk_tv() {
            return Err("TV kiosk is read-only.".to_owned());
        }
        let Some(doc) = &self.workspace.active_doc else {
            return Err("No active document.".to_owned());
        };
        let prompt_str = prompt.into();
        let session = self.ag.inline_command.get_or_insert_with(|| {
            let offset = doc
                .buffer
                .line_byte_range(doc.cursor_line as u64)
                .map_or(srx_proto::ByteOffset(0), |r| r.start);
            let mut s = srx_editor::InlineCommandSession::open_at_cursor(
                offset,
                doc.buffer.rev(),
                prompt_str.clone(),
            );
            s.capture_span_anchor(&doc.buffer, &doc.rel_path);
            s
        });
        session.prompt = prompt_str;
        session.source = srx_editor::InlineEditSource::DeterministicLsp;
        let hunks = session
            .stage_proposal_reanchored(&doc.buffer, replacement)
            .map_err(|e| e.to_string())?;
        let count = hunks.len();
        self.status_message = format!("Quick-fix preview ready ({count} hunk(s)).");
        Ok(count)
    }

    pub(crate) fn ide_accept_tab_full(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ag.ide_completion.dismiss();
            return;
        };
        match self.ag.ide_completion.accept_full(&mut doc.buffer) {
            Ok(srx_editor::TabAcceptOutcome::Edited { applied, .. }) => {
                doc.dirty = true;
                let applied_len = applied.len();
                self.refresh_active_code_lenses();
                self.status_message = format!("Tab accepted ({applied_len} B).");
            }
            Ok(srx_editor::TabAcceptOutcome::Jumped(target)) => {
                doc.cursor_line = target.line.min(doc.line_count().saturating_sub(1));
                self.status_message = format!("Tab jumped to line {}.", doc.cursor_line + 1);
            }
            Ok(srx_editor::TabAcceptOutcome::AlreadyImported { symbol }) => {
                self.status_message = format!("`{symbol}` is already imported.");
            }
            Err(err) => {
                self.status_message = format!("Tab accept failed: {err}");
            }
        }
    }

    pub(crate) fn ide_accept_tab_word(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ag.ide_completion.dismiss();
            return;
        };
        match self.ag.ide_completion.accept_word(&mut doc.buffer) {
            Ok(word) => {
                doc.dirty = true;
                self.refresh_active_code_lenses();
                self.status_message = format!("Accepted word: {word}");
            }
            Err(err) => {
                self.status_message = format!("Word accept failed: {err}");
            }
        }
    }

    pub(crate) fn ide_accept_inline_command(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ag.inline_command = None;
            return;
        };
        let Some(mut session) = self.ag.inline_command.take() else {
            return;
        };
        match session.accept(&mut doc.buffer) {
            Ok(rev) => {
                self.ag.last_inline_checkpoint = session.undo_checkpoint.take();
                doc.dirty = true;
                self.refresh_active_code_lenses();
                self.status_message = format!("Cmd+I applied (rev {}).", rev.0);
            }
            Err(err) => {
                self.ag.inline_command = Some(session);
                self.status_message = format!("Cmd+I accept failed: {err}");
            }
        }
    }

    pub(crate) fn ide_undo_inline_command(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(cp) = self.ag.last_inline_checkpoint.take() else {
            return;
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ag.last_inline_checkpoint = Some(cp);
            return;
        };
        match doc.buffer.restore_checkpoint(&cp) {
            Ok(rev) => {
                doc.dirty = true;
                self.refresh_active_code_lenses();
                self.status_message = format!("Cmd+I undone (rev {}).", rev.0);
            }
            Err(err) => {
                self.ag.last_inline_checkpoint = Some(cp);
                self.status_message = format!("Cmd+I undo failed: {err}");
            }
        }
    }

    pub(crate) fn ide_apply_inline_diff(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(overlay) = self.ag.inline_diff.take() else {
            return;
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ag.inline_diff = Some(overlay);
            return;
        };
        let replacement = overlay.materialize_text();
        let rev = doc.buffer.rev();
        let edit = srx_editor::TextEdit {
            range: srx_proto::ByteOffset(0)..doc.buffer.len_bytes(),
            replacement,
        };
        match doc.buffer.apply_batch(rev, &[edit]) {
            Ok(new_rev) => {
                doc.dirty = true;
                self.refresh_active_code_lenses();
                self.status_message = format!("Applied inline diff hunks (rev {}).", new_rev.0);
            }
            Err(err) => {
                self.ag.inline_diff = Some(overlay);
                self.status_message = format!("Apply inline diff failed: {err}");
            }
        }
    }

    pub(crate) fn ide_reject_inline_command(&mut self) {
        if let Some(mut session) = self.ag.inline_command.take() {
            if let Some(change_id) = session.change_id.clone()
                && let Some(sd) = self.shell.daemon_state_dir()
            {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).cancel_inline_edit(
                    &srx_proto::InlineEditCancelReq {
                        change_id,
                        reason: Some("user rejected".to_owned()),
                    },
                );
            }
            session.reject();
        }
        self.ag.inline_cmd_prompt.clear();
        self.active_input = InputTarget::None;
        self.status_message = "Cmd+I edit rejected.".to_owned();
    }

    /// Processes a single normalized keystroke for interactive tabs and shortcuts.
    ///
    /// Returns `true` when state changed or the keystroke was consumed.
    pub fn handle_key_input(
        &mut self,
        key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
    ) -> bool {
        self.handle_key_input_with_modifiers(key, key_char, ctrl, platform, false)
    }

    /// Processes a normalized keystroke including `Shift` for workspace and editor shortcuts.
    ///
    /// Returns `true` when state changed or the keystroke was consumed.
    pub fn handle_key_input_with_modifiers(
        &mut self,
        key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
        shift: bool,
    ) -> bool {
        self.handle_key_input_full(key, key_char, ctrl, platform, shift, false)
    }

    /// Processes a normalized keystroke including `Shift` and `Alt` (`Alt+A` approval capsule).
    fn pending_capsule_items(&self) -> Vec<(bool, String)> {
        let live = self.shell.live_state();
        let mut items = Vec::new();
        for ap in &live.approvals {
            if ap.status == "pending" {
                items.push((true, ap.id.clone()));
            }
        }
        for gate in &live.gates {
            if gate.status == srx_proto::GateStatus::Open {
                items.push((false, gate.id.clone()));
            }
        }
        items
    }

    pub fn handle_key_input_full(
        &mut self,
        key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
        shift: bool,
        alt: bool,
    ) -> bool {
        let lower_key = key.to_ascii_lowercase();

        // Read-only TV kiosk permits directional D-pad navigation and read-only search focus (`INV-SURF-10`).
        if self.shell.is_kiosk_tv() {
            if !ctrl && !platform && !alt {
                let dir = match lower_key.as_str() {
                    "up" => Some(DpadDir::Up),
                    "down" => Some(DpadDir::Down),
                    "left" => Some(DpadDir::Left),
                    "right" => Some(DpadDir::Right),
                    _ => None,
                };
                if let Some(d) = dir {
                    let _ = self.navigate_tv_dpad(d);
                    return true;
                }
            }
            let is_read_only_search = (ctrl || platform) && !alt && lower_key == "f";
            if !is_read_only_search {
                return false;
            }
        }

        // Cmd+Shift+J / Ctrl+Shift+J toggles the peer MainStage Outliner view (`PaneKind::DocsOutline`).
        if (ctrl || platform) && shift && !alt && lower_key == "j" {
            self.toggle_outliner_view();
            return true;
        }

        // Alt+A opens or minimizes the non-stealing Cedar approval capsule without deciding.
        if alt && !ctrl && !platform && lower_key == "a" {
            self.toggle_approval_capsule();
            return true;
        }

        // Sealed ApprovalCard strictly blocks Esc (`VER-SURF-27`) and traps non-Alt+A focus.
        if self.approval_capsule_open {
            let pending = self.pending_capsule_items();
            let count = pending.len();
            if self.approval_selected >= count {
                self.approval_selected = count.saturating_sub(1);
            }
            match lower_key.as_str() {
                "escape" => {
                    let _ = self.shell.overlays.handle_escape();
                    self.approval_esc_hint_visible = true;
                    self.status_message = crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT.to_owned();
                }
                "up" | "backtab" => {
                    let prev = self.approval_selected;
                    self.approval_selected = self.approval_selected.saturating_sub(1);
                    if self.approval_selected != prev {
                        self.approval_dwell_started_at = Some(std::time::Instant::now());
                    }
                }
                "down" | "tab" => {
                    if self.approval_selected + 1 < count {
                        self.approval_selected += 1;
                        self.approval_dwell_started_at = Some(std::time::Instant::now());
                    }
                }
                "enter" | "a" if !ctrl && !platform && !alt && !self.shell.is_kiosk_tv() => {
                    if let Some((is_approval, id)) = pending.get(self.approval_selected).cloned() {
                        let res = if is_approval {
                            self.decide_approval(id, true)
                        } else {
                            self.resolve_gate(id, "approve".to_owned())
                        };
                        self.apply_action_status(res);
                        let remaining = self.pending_capsule_items().len();
                        if self.approval_selected >= remaining {
                            self.approval_selected = remaining.saturating_sub(1);
                        }
                    }
                }
                "d" if !ctrl && !platform && !alt && !self.shell.is_kiosk_tv() => {
                    if let Some((true, id)) = pending.get(self.approval_selected).cloned() {
                        let res = self.decide_approval(id, false);
                        self.apply_action_status(res);
                        let remaining = self.pending_capsule_items().len();
                        if self.approval_selected >= remaining {
                            self.approval_selected = remaining.saturating_sub(1);
                        }
                    }
                }
                _ => {}
            }
            return true;
        }

        // Modal overlays own keyboard input until dismissed with Escape.
        if self.palette_open {
            match lower_key.as_str() {
                "escape" => self.close_overlays(),
                "up" => self.palette_selected = self.palette_selected.saturating_sub(1),
                "down" => {
                    let count = self.filtered_palette_entries().len();
                    if self.palette_selected + 1 < count {
                        self.palette_selected += 1;
                    }
                }
                "enter" => self.execute_palette_index(self.palette_selected),
                "backspace" => {
                    self.palette_query.pop();
                    self.palette_selected = 0;
                }
                _ if !ctrl && !platform => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch
                        && self.palette_query.len().saturating_add(chunk.len())
                            <= MAX_INPUT_BUF_BYTES
                    {
                        self.palette_query.push_str(chunk);
                        self.palette_selected = 0;
                    }
                }
                _ => return false,
            }
            return true;
        }
        if self.morph_popover_open {
            let steps: [(bool, u8, Option<srx_proto::FidelityProfile>); 7] = [
                (true, 100, None),
                (false, 0, Some(srx_proto::FidelityProfile::Plain)),
                (false, 20, Some(srx_proto::FidelityProfile::Solid)),
                (false, 40, Some(srx_proto::FidelityProfile::Flat)),
                (false, 60, Some(srx_proto::FidelityProfile::Balanced)),
                (false, 80, Some(srx_proto::FidelityProfile::Layered)),
                (false, 100, Some(srx_proto::FidelityProfile::Optical)),
            ];
            let current_idx: usize = if self.shell.morph_slider.auto {
                0
            } else {
                match self.shell.morph_slider.preferred_profile {
                    Some(srx_proto::FidelityProfile::Plain) => 1,
                    Some(srx_proto::FidelityProfile::Solid) => 2,
                    Some(srx_proto::FidelityProfile::Flat) => 3,
                    Some(srx_proto::FidelityProfile::Balanced) => 4,
                    Some(srx_proto::FidelityProfile::Layered) => 5,
                    Some(srx_proto::FidelityProfile::Optical) => 6,
                    None => 0,
                }
            };
            let apply_step = |this: &mut Self, idx: usize| {
                let (auto, pct, pref) = steps[idx];
                this.apply_morph_slider_change(auto, pct, pref);
            };
            match lower_key.as_str() {
                "escape" => self.close_overlays(),
                "a" => apply_step(self, 0),
                "0" => apply_step(self, 1),
                "1" => apply_step(self, 2),
                "2" => apply_step(self, 3),
                "3" => apply_step(self, 4),
                "4" => apply_step(self, 5),
                "5" => apply_step(self, 6),
                "left" => apply_step(self, current_idx.saturating_sub(1)),
                "right" => apply_step(self, (current_idx + 1).min(steps.len() - 1)),
                "home" => apply_step(self, 0),
                "end" => apply_step(self, steps.len() - 1),
                "b" => {
                    let next = match self.shell.host_snapshot.backdrop_mode {
                        srx_kit::BackdropMode::Auto => srx_kit::BackdropMode::Vibrancy,
                        srx_kit::BackdropMode::Vibrancy => srx_kit::BackdropMode::Opaque,
                        srx_kit::BackdropMode::Opaque => srx_kit::BackdropMode::Auto,
                    };
                    self.apply_backdrop_mode_change(next);
                }
                _ => return false,
            }
            return true;
        }
        if self.quota_panel.popover_open {
            if lower_key == "escape" {
                self.close_overlays();
                return true;
            }
            return false;
        }
        if self.settings_open {
            match lower_key.as_str() {
                "escape" => {
                    self.close_overlays();
                    return true;
                }
                "backspace" => {
                    self.ag.settings_search.pop();
                    return true;
                }
                _ if !ctrl && !platform => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch
                        && self.ag.settings_search.len().saturating_add(chunk.len())
                            <= MAX_INPUT_BUF_BYTES
                    {
                        self.ag.settings_search.push_str(chunk);
                        return true;
                    }
                    return false;
                }
                _ => return false,
            }
        }

        // On macOS Cmd (`platform`) drives workbench chrome; on Windows/Linux Ctrl drives it
        // outside TerminalLive (while preserving Ctrl+K clear inside active inline text inputs).
        let workbench_mod = (platform && !ctrl)
            || (ctrl && !platform && self.active_input != InputTarget::TerminalLive);
        if workbench_mod {
            match lower_key.as_str() {
                "k" if (platform && !ctrl) || self.active_input == InputTarget::None => {
                    self.open_palette();
                    return true;
                }
                "," | "comma" => {
                    self.open_settings();
                    return true;
                }
                "\\" | "backslash" => {
                    self.cycle_center_split();
                    return true;
                }
                "i" if shift => {
                    self.toggle_inspector(None);
                    return true;
                }
                "p" if shift => {
                    self.open_palette();
                    return true;
                }
                "m" if shift || alt => {
                    self.toggle_workspace_mode();
                    return true;
                }
                "b" if !shift => {
                    self.sidebar_collapsed = !self.sidebar_collapsed;
                    self.persist_workbench_layout();
                    return true;
                }
                "j" if !shift => {
                    self.toggle_terminal_drawer();
                    return true;
                }
                "t" if !shift => {
                    self.new_terminal_and_focus();
                    return true;
                }
                "w" if !shift && self.active_input != InputTarget::TerminalLive => {
                    if let Some(rel) = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .map(|d| d.rel_path.clone())
                    {
                        self.close_editor_tab(&rel);
                    }
                    return true;
                }
                _ => {}
            }
        }

        // Inside TerminalLive, unshifted Ctrl+* MUST reach the shell untouched (POSIX/tmux/vim).
        if self.active_input == InputTarget::TerminalLive {
            if self.shell.is_kiosk_tv() {
                self.active_input = InputTarget::None;
                self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
                return true;
            }
            if platform && !ctrl {
                match lower_key.as_str() {
                    "`" | "backquote" | "j" if !shift => {
                        self.toggle_terminal_drawer();
                        return true;
                    }
                    "b" if !shift => {
                        self.sidebar_collapsed = !self.sidebar_collapsed;
                        self.persist_workbench_layout();
                        return true;
                    }
                    "p" if !shift => {
                        self.active_tab = DesktopTab::Editor;
                        self.active_input = InputTarget::QuickOpen;
                        return true;
                    }
                    _ => return false,
                }
            }
            if ctrl && shift && (lower_key == "`" || lower_key == "backquote" || lower_key == "j") {
                self.toggle_terminal_drawer();
                return true;
            }
            if shift && lower_key == "pageup" {
                if let Some(sid) = &self.selected_session
                    && let Some(term) = self.terminal_emulators.get_mut(sid)
                {
                    term.scroll_up(10);
                }
                return true;
            }
            if shift && lower_key == "pagedown" {
                if let Some(sid) = &self.selected_session
                    && let Some(term) = self.terminal_emulators.get_mut(sid)
                {
                    term.scroll_down(10);
                }
                return true;
            }
            if let Some(bytes) = encode_keystroke_with_alt(key, key_char, ctrl, false, shift) {
                if self.selected_session.is_none() && self.shell.live_state().connected {
                    let _ = self.spawn_shell_session();
                }
                self.term_selection = None;
                self.snap_active_terminal_bottom();
                let res = self.send_session_input(bytes);
                self.apply_action_status(res);
                return true;
            }
            return false;
        }

        let mod_primary = ctrl || platform;

        if shift && !mod_primary && lower_key == "f11" {
            let res = self.toggle_distraction_free().map(|_| ());
            self.apply_action_status(res);
            return true;
        }
        if mod_primary
            && (lower_key == "`" || lower_key == "backquote" || (!shift && lower_key == "j"))
        {
            self.toggle_terminal_drawer();
            return true;
        }
        if mod_primary && !shift && lower_key == "b" {
            self.sidebar_collapsed = !self.sidebar_collapsed;
            self.persist_workbench_layout();
            self.status_message = if self.sidebar_collapsed {
                "Sidebar hidden.".to_owned()
            } else {
                "Sidebar visible.".to_owned()
            };
            return true;
        }
        if mod_primary && shift && lower_key == "f" {
            self.active_tab = DesktopTab::Editor;
            self.active_input = InputTarget::WorkspaceSearch;
            self.status_message = "Workspace search active. Type query and press Enter.".to_owned();
            return true;
        }
        if mod_primary && !shift && lower_key == "f" {
            self.active_tab = DesktopTab::Editor;
            self.active_input = InputTarget::EditorFind;
            self.status_message = "Find in file active. Type query and press Enter.".to_owned();
            return true;
        }
        if mod_primary && lower_key == "p" {
            self.active_tab = DesktopTab::Editor;
            self.active_input = InputTarget::QuickOpen;
            self.status_message = "Jump Anywhere active. Type to filter, Enter to open.".to_owned();
            return true;
        }
        if mod_primary && lower_key == "s" && self.active_tab == DesktopTab::Editor {
            let res = self.save_active_document().map(|_| ());
            self.apply_action_status(res);
            return true;
        }
        if mod_primary
            && !shift
            && lower_key == "i"
            && self.active_tab == DesktopTab::Editor
            && self.active_input != InputTarget::TerminalLive
        {
            self.open_inline_command_prompt();
            return true;
        }
        if self.active_tab == DesktopTab::Editor
            && self.active_input != InputTarget::TerminalLive
            && self.ag.ide_completion.is_active()
        {
            if !mod_primary && !shift && lower_key == "tab" {
                self.ide_accept_tab_full();
                return true;
            }
            if mod_primary && !shift && lower_key == "right" {
                self.ide_accept_tab_word();
                return true;
            }
            if !mod_primary && lower_key == "escape" {
                self.ag.ide_completion.dismiss();
                self.status_message = "Tab suggestion dismissed.".to_owned();
                return true;
            }
        }
        if ctrl && lower_key == "c" && self.active_input == InputTarget::SessionCommand {
            let res = self.send_session_input("\x03".to_owned());
            self.apply_action_status(res);
            return true;
        }
        if mod_primary && lower_key == "k" && self.active_input != InputTarget::None {
            if let Some(buf) = self.active_input_buf_mut() {
                buf.clear();
            }
            return true;
        }

        // Interactive EditorCanvas handles Undo/Redo, Vim/Helix modal keys, and direct typing.
        if self.active_input == InputTarget::EditorCanvas {
            let kiosk = self.shell.is_kiosk_tv();
            if kiosk {
                self.active_input = InputTarget::None;
                self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
                return true;
            }
            let mod_primary = ctrl || platform;
            if mod_primary && !shift && lower_key == "z" {
                let res = self.execute_palette_action("editor: undo");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && lower_key == "z" {
                let res = self.execute_palette_action("editor: redo");
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && lower_key == "s" {
                let res = self.save_active_document().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && lower_key == "u" {
                let res = self.soft_undo().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && lower_key == "u" {
                let res = self.soft_redo().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && !shift && lower_key == "f2" {
                let res = self.toggle_bookmark().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && !shift && lower_key == "f2" {
                let res = self.next_bookmark().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if !mod_primary && shift && lower_key == "f2" {
                let res = self.prev_bookmark().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if mod_primary && shift && lower_key == "f2" {
                let res = self.clear_bookmarks();
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && !shift && lower_key == "q" {
                let res = self.toggle_macro_recording().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            if ctrl && !platform && shift && lower_key == "q" {
                let res = self.play_last_macro().map(|_| ());
                self.apply_action_status(res);
                return true;
            }
            let Some(doc) = self.workspace.active_doc.as_mut() else {
                self.active_input = InputTarget::None;
                return false;
            };
            let keymap = doc.modal.mode();
            if matches!(keymap, KeymapMode::Vim | KeymapMode::Helix) {
                let key_text = match key_char {
                    Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => c.to_owned(),
                    _ if lower_key == "space" => " ".to_owned(),
                    _ => key.to_owned(),
                };
                let mk = ModalKey {
                    key: key_text,
                    ctrl,
                    alt: false,
                    shift,
                };
                let mut ex_write = false;
                let res = match doc.apply_modal_key(&mk, kiosk) {
                    Ok(out) => {
                        if let Some(hint) = out.status_hint {
                            self.status_message = hint;
                        }
                        ex_write = out.ex_command.as_deref() == Some("w");
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                let did_edit = res.is_ok();
                if ex_write {
                    let save_res = self.save_active_document().map(|_| ());
                    self.apply_action_status(save_res);
                } else {
                    self.apply_action_status(res);
                }
                if did_edit {
                    let _ = self.zed_collab.on_local_edit();
                }
                self.workspace.sync_active_doc_into_map();
                self.refresh_active_code_lenses();
                return true;
            }
            match lower_key.as_str() {
                "escape" => {
                    self.active_input = InputTarget::None;
                    return true;
                }
                "backspace" => {
                    let res = doc.backspace_at_cursor(kiosk).map(|_| ());
                    if res.is_ok() {
                        let _ = self.zed_collab.on_local_edit();
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                "enter" => {
                    let ln = doc.cursor_line + 1;
                    let rel = doc.rel_path.clone();
                    let res = doc.newline_with_auto_indent(kiosk);
                    if res.is_ok() {
                        let _ = self.zed_collab.on_local_edit();
                        let author = UiDeltaAuthor::Human("local-user".to_owned());
                        let _ = self.zed_delta.record_edit_op(
                            author.clone(),
                            &rel,
                            ln,
                            ln + 1,
                            1,
                            "Inserted newline",
                            kiosk,
                        );
                        self.sync_delta_record_op(&author, &rel, ln, ln + 1, 1, "Inserted newline");
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                "tab" if !mod_primary => {
                    let res = doc.insert_text_at_cursor("    ", kiosk);
                    if res.is_ok() {
                        let _ = self.zed_collab.on_local_edit();
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.apply_action_status(res);
                    return true;
                }
                _ if !mod_primary => {
                    let ch = match key_char {
                        Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => Some(c),
                        _ if lower_key == "space" => Some(" "),
                        _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => {
                            Some(key)
                        }
                        _ => None,
                    };
                    if let Some(chunk) = ch {
                        let res = doc.insert_text_at_cursor(chunk, kiosk);
                        if res.is_ok() {
                            let _ = self.zed_collab.on_local_edit();
                        }
                        self.workspace.sync_active_doc_into_map();
                        self.refresh_active_code_lenses();
                        self.apply_action_status(res);
                        return true;
                    }
                }
                _ => {}
            }
            return false;
        }

        if self.active_input == InputTarget::None {
            return false;
        }
        if self.shell.is_kiosk_tv()
            && matches!(
                self.active_input,
                InputTarget::EditorLine
                    | InputTarget::EditorCanvas
                    | InputTarget::SessionCommand
                    | InputTarget::TerminalLive
                    | InputTarget::ChatComposer
                    | InputTarget::InlineCommand
                    | InputTarget::SchedulePrompt
                    | InputTarget::ScheduleCron
            )
        {
            self.active_input = InputTarget::None;
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return true;
        }

        match lower_key.as_str() {
            "escape" => {
                self.active_input = InputTarget::None;
                return true;
            }
            "tab" => {
                if self.active_input == InputTarget::ChatComposer {
                    let files: Vec<String> = self
                        .workspace
                        .files
                        .iter()
                        .take(128)
                        .map(|f| f.rel_path.clone())
                        .collect();
                    if self.ag.apply_chat_typeahead_top(&files) {
                        return true;
                    }
                }
                return false;
            }
            "backspace" => {
                if let Some(buf) = self.active_input_buf_mut() {
                    buf.pop();
                }
                return true;
            }
            "enter" => {
                let res = match self.active_input {
                    InputTarget::QuickOpen => self.submit_quick_open(),
                    InputTarget::WorkspaceSearch => self.run_workspace_search().map(|_| ()),
                    InputTarget::EditorFind => self.submit_editor_find().map(|_| ()),
                    InputTarget::EditorLine => self.commit_editor_line(),
                    InputTarget::SessionCommand => self.submit_session_command(),
                    InputTarget::ChatComposer => {
                        self.submit_chat_composer_live();
                        return true;
                    }
                    InputTarget::InlineCommand => {
                        self.submit_inline_command();
                        return true;
                    }
                    InputTarget::BrowserUrl => {
                        self.browser_navigate_active();
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::SettingsSearch => {
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::SchedulePrompt => {
                        self.create_schedule_from_input();
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::ScheduleCron => {
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::OcSessionSearch | InputTarget::OcTimelineFind => {
                        self.active_input = InputTarget::None;
                        return true;
                    }
                    InputTarget::None | InputTarget::TerminalLive | InputTarget::EditorCanvas => {
                        Ok(())
                    }
                };
                self.apply_action_status(res);
                return true;
            }
            "up" if self.active_input == InputTarget::EditorLine => {
                if let Some(line) = self.workspace.active_doc.as_ref().map(|d| d.cursor_line) {
                    let _ = self.select_editor_line(line.saturating_sub(1));
                }
                return true;
            }
            "down" if self.active_input == InputTarget::EditorLine => {
                if let Some(line) = self.workspace.active_doc.as_ref().map(|d| d.cursor_line) {
                    let _ = self.select_editor_line(line.saturating_add(1));
                }
                return true;
            }
            _ => {}
        }

        if mod_primary {
            return false;
        }

        let insert_opt = match key_char {
            Some(ch) if !ch.is_empty() && !ch.chars().any(char::is_control) => Some(ch),
            _ if lower_key == "space" => Some(" "),
            _ if key.chars().count() == 1 && !key.chars().any(char::is_control) => Some(key),
            _ => None,
        };
        if let Some(chunk) = insert_opt
            && let Some(buf) = self.active_input_buf_mut()
            && buf.len().saturating_add(chunk.len()) <= MAX_INPUT_BUF_BYTES
        {
            buf.push_str(chunk);
            return true;
        }
        false
    }

    /// Builds a confined external editor launch vector (`--` before path) via `srx_sys::desktop::ExternalLauncher`.
    pub fn build_external_editor_command(
        &self,
        editor_bin: &str,
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = self
            .workspace
            .root
            .as_deref()
            .ok_or_else(|| SurfaceError::Platform("no workspace root bound".to_owned()))?;
        srx_sys::desktop::ExternalLauncher::editor_command(editor_bin, root, rel_path)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Builds a confined `"Open in..."` launch vector checked against a user-global allowlist (`INV-SURF-02`).
    pub fn build_external_open_command(
        &self,
        launcher_bin: &str,
        user_global_allowlist: &[String],
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = self
            .workspace
            .root
            .as_deref()
            .ok_or_else(|| SurfaceError::Platform("no workspace root bound".to_owned()))?;
        srx_sys::desktop::ExternalLauncher::launcher_command(
            launcher_bin,
            user_global_allowlist,
            root,
            rel_path,
        )
        .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Opens a confined workspace file and switches to `Editor` or `Preview`.
    pub fn open_workspace_file(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        let kind = self.workspace.open_file(rel_path)?;
        if !self.open_tabs.iter().any(|p| p == rel_path) {
            if self.open_tabs.len() >= 12 {
                self.open_tabs.remove(0);
            }
            self.open_tabs.push(rel_path.to_owned());
        }
        if let Some(doc) = &self.workspace.active_doc {
            self.editor_line_buf = doc
                .visible_lines(doc.cursor_line, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
            if !self.shell.is_kiosk_tv() {
                let title = rel_path.rsplit('/').next().unwrap_or(rel_path).to_owned();
                let content = doc
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                    .unwrap_or_default();
                let _ = self
                    .shell
                    .dispatch_ide_action(crate::ide::IdeAction::OpenFile {
                        group_id: srx_kit::EditorGroupId(1),
                        path: rel_path.to_owned(),
                        title,
                        content,
                        preview: false,
                    });
            }
        }
        self.active_tab = match kind {
            FilePreviewKind::Image | FilePreviewKind::Pdf | FilePreviewKind::Binary => {
                DesktopTab::Preview
            }
            FilePreviewKind::Code | FilePreviewKind::Markdown => DesktopTab::Editor,
        };
        let lower_rel = rel_path.to_ascii_lowercase();
        let needs_external_handoff = kind == FilePreviewKind::Pdf
            || lower_rel.ends_with(".svg")
            || lower_rel.ends_with(".svgz")
            || lower_rel.ends_with(".mp3")
            || lower_rel.ends_with(".wav")
            || lower_rel.ends_with(".mp4")
            || lower_rel.ends_with(".webm");
        self.status_message = if needs_external_handoff {
            format!(
                "Opened {rel_path} ({}; external handoff via Open in...).",
                kind.label()
            )
        } else {
            format!("Opened {rel_path} ({}).", kind.label())
        };
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        self.refresh_active_code_lenses();
        Ok(())
    }

    /// Opens the currently loaded editor document inside the safe `Preview` tab.
    pub fn open_active_in_preview(&mut self) -> Result<(), SurfaceError> {
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        self.workspace.open_preview(&rel_path)?;
        self.active_tab = DesktopTab::Preview;
        self.status_message = format!("Previewing {rel_path}.");
        Ok(())
    }

    /// Appends a line to the active editor document (blocked in TV kiosk mode).
    pub fn append_editor_note(&mut self, line: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.append_line(line, kiosk)?;
        self.status_message = format!("Edited {} (rev {}).", doc.rel_path, doc.rev());
        self.refresh_active_code_lenses();
        Ok(())
    }

    /// Saves the active editor document atomically (blocked on kiosk, protected paths, and secrets).
    pub fn save_active_document(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(root) = self.workspace.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let written = doc.save_confined(&root, kiosk)?;
        self.status_message = format!("Saved {} ({written} B).", doc.rel_path);
        Ok(written)
    }

    /// Discards unsaved changes in the active editor document (blocked in TV kiosk mode).
    pub fn revert_active_document(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.revert(kiosk)?;
        self.workspace.editor_scroll_line = 0;
        self.status_message = format!("Reverted {}.", doc.rel_path);
        self.refresh_active_code_lenses();
        Ok(())
    }

    /// Searches the active editor document and returns the match count.
    pub fn search_active_document(&mut self, query: &str) -> usize {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return 0;
        };
        let hits = doc.search(query);
        self.status_message = format!("Search '{query}': {hits} match(es) in {}.", doc.rel_path);
        hits
    }

    pub(crate) fn apply_action_status(&mut self, res: Result<(), SurfaceError>) {
        if let Err(err) = res {
            self.status_message = format!("Action failed: {err}");
            self.mark_region_dirty(PartRegion::StatusBar);
        }
    }

    fn render_preview_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let Some(payload) = &self.workspace.active_preview else {
            return div()
                .flex()
                .flex_col()
                .flex_1()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_muted))
                .child("No active preview. Select a Markdown, image, PDF, or code file.");
        };

        let can_open_editor = matches!(
            payload.kind,
            FilePreviewKind::Code | FilePreviewKind::Markdown
        );
        let open_rel = payload.rel_path.clone();
        let header = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .child(format!(
                        "{} | {} | {} B",
                        payload.rel_path,
                        payload.kind.label(),
                        payload.size_bytes
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .when(can_open_editor, |el| {
                        el.child(
                            div()
                                .id("btn-preview-open-editor")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_file(&open_rel);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Open in Editor"),
                        )
                    })
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.status_pass))
                            .child("Zero WebViews"),
                    ),
            );

        let content = match &payload.output {
            PreviewRenderOutput::Markdown {
                safe_text,
                mermaid_blocks,
            } => {
                let mut text_panel = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle));
                for line in safe_text.lines().take(60) {
                    text_panel = text_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(line.to_owned()),
                    );
                }
                let mut wrap = div().flex().flex_col().flex_1().gap_2().child(text_panel);
                for (idx, block) in mermaid_blocks.iter().enumerate() {
                    wrap = wrap.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_3()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                                    .child(format!("Mermaid Diagram #{}", idx + 1)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                    .child(block.clone()),
                            ),
                    );
                }
                wrap
            }
            PreviewRenderOutput::ImageMeta {
                width,
                height,
                format,
            } => div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!("Image Preview ({format})")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .child(format!(
                            "Dimensions: {width}x{height} | Size: {} B",
                            payload.size_bytes
                        )),
                ),
            PreviewRenderOutput::PdfHeader { version, bytes_len } => div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!("PDF Metadata (%PDF-{version})")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .child(format!(
                            "Size: {bytes_len} B | Pure-Rust header inspection (no mupdf). Use system viewer for full page rendering."
                        )),
                ),
            PreviewRenderOutput::RawFallback { reason, bytes_len } => div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8_to_gpui(chrome.status_warn))
                        .child(format!("Raw Fallback: {reason}")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child(format!("Payload size: {bytes_len} B")),
                ),
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(header)
            .child(content)
    }

    fn render_board_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let worktrees = &self.shell.live_state().worktrees;
        let kiosk = self.shell.is_kiosk_tv();
        let selected_wt = self.selected_worktree.clone();
        let columns = [
            ("Todo", WorktreeCardState::Todo),
            ("In Progress", WorktreeCardState::InProgress),
            ("In Review", WorktreeCardState::InReview),
            ("Done", WorktreeCardState::Completed),
        ];

        let mut row = div().flex().flex_row().flex_1().gap_3();
        for (title, state) in columns {
            let matching: Vec<_> = worktrees.iter().filter(|w| w.card_state == state).collect();
            let mut col = div()
                .flex()
                .flex_col()
                .flex_1()
                .gap_2()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!("{title} ({})", matching.len())),
                );

            for wt in matching {
                let wt_id_sel = wt.id.clone();
                let wt_id_move = wt.id.clone();
                let is_sel = selected_wt.as_deref() == Some(wt.id.as_str());
                let bg = if is_sel {
                    rgba8_to_gpui(chrome.bg_selection)
                } else {
                    rgba8_to_gpui(chrome.bg_elevated)
                };
                let (next_label, next_state) = match wt.card_state {
                    WorktreeCardState::Todo => ("Start", WorktreeCardState::InProgress),
                    WorktreeCardState::InProgress => ("Review", WorktreeCardState::InReview),
                    WorktreeCardState::InReview => ("Done", WorktreeCardState::Completed),
                    WorktreeCardState::Completed => ("Reopen", WorktreeCardState::InProgress),
                };
                col = col.child(
                    div()
                        .id(SharedString::from(format!("board-wt-{}", wt.id)))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .p_2()
                        .rounded_sm()
                        .bg(bg)
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_worktree(wt_id_sel.clone());
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(wt.slug.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .child(wt.branch.clone()),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "btn-move-wt-{}",
                                                wt.id
                                            )))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                                            .border_1()
                                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.update_worktree_card_state(
                                                    wt_id_move.clone(),
                                                    next_state,
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(next_label),
                                    )
                                }),
                        ),
                );
            }
            row = row.child(col);
        }
        row
    }

    /// Loads the live Mermaid `plan/` dependency graph from `srxd` (`CMD_PLAN_GRAPH`).
    pub fn load_plan_graph(&mut self) -> Result<usize, SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanGraph)?;
        match result {
            DesktopLiveResult::PlanGraph(markdown) => {
                let mut board = parse_mermaid_flowchart_to_board(&markdown)?;
                let node_count = board.nodes.len();
                let edge_count = board.edges.len();
                let layout = board.compute_layout(self.plan_direction_lr, &[]);
                let cycles = layout.cycle_edges;
                self.shell.plan_board = board;
                self.plan_mermaid = Some(markdown);
                self.plan_layout = Some(layout);
                let _ = self.load_plan_items();
                self.status_message = if cycles > 0 {
                    format!(
                        "Loaded roadmap: {node_count} nodes, {edge_count} edges, {cycles} cycle(s)."
                    )
                } else {
                    format!("Loaded roadmap: {node_count} nodes, {edge_count} edges.")
                };
                Ok(node_count)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Loads structured `plan/tasks/*.md` items from `srxd` (`rpc_kind::PLAN_LIST`).
    pub fn load_plan_items(&mut self) -> Result<usize, SurfaceError> {
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanList)?;
        match result {
            DesktopLiveResult::PlanList(resp) => {
                let count = resp.items.len();
                self.plan_items = resp.items;
                if self.selected_plan_key.is_none()
                    || !self
                        .plan_items
                        .iter()
                        .any(|i| Some(&i.key) == self.selected_plan_key.as_ref())
                {
                    self.selected_plan_key = self.plan_items.first().map(|i| i.key.clone());
                }
                Ok(count)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Selects one plan task key in the Roadmap inspector and loads its Markdown body preview.
    pub fn select_plan_item(&mut self, key: String) {
        self.selected_plan_key = Some(key);
        if self.shell.live_state().connected {
            let _ = self.load_selected_plan_detail();
        }
    }

    /// Loads the selected plan task metadata and redacted Markdown body (`rpc_kind::PLAN_GET`).
    pub fn load_selected_plan_detail(&mut self) -> Result<PlanGetResponse, SurfaceError> {
        let Some(key) = self.selected_plan_key.clone() else {
            return Err(SurfaceError::Platform("no plan task selected".to_owned()));
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanGet(PlanGetRequest { key }))?;
        match result {
            DesktopLiveResult::PlanDetail(detail) => {
                self.selected_plan_detail = Some(detail.clone());
                Ok(detail)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Updates a plan task title, priority, or Markdown body via `rpc_kind::PLAN_MUTATE`.
    pub fn update_plan_task(
        &mut self,
        key: String,
        title: Option<String>,
        priority: Option<String>,
        body_markdown: Option<String>,
    ) -> Result<PlanListItem, SurfaceError> {
        let expected_blake3_hex = self
            .plan_items
            .iter()
            .find(|i| i.key == key)
            .map(|i| i.content_blake3_hex.clone());
        let op = PlanMutationOp::UpdateTask {
            key,
            title,
            priority,
            body_markdown,
            expected_blake3_hex,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!(
                    "Updated {} ({} {}).",
                    resp.item.key, resp.item.priority, resp.item.title
                );
                let _ = self.load_plan_graph();
                let _ = self.load_selected_plan_detail();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Deletes an unblocked plan task via `rpc_kind::PLAN_MUTATE` (blocked in TV kiosk mode).
    pub fn delete_plan_task(&mut self, key: String) -> Result<PlanListItem, SurfaceError> {
        let expected_blake3_hex = self
            .plan_items
            .iter()
            .find(|i| i.key == key)
            .map(|i| i.content_blake3_hex.clone());
        let op = PlanMutationOp::DeleteTask {
            key: key.clone(),
            expected_blake3_hex,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                if self.selected_plan_key.as_deref() == Some(key.as_str()) {
                    self.selected_plan_key = None;
                    self.selected_plan_detail = None;
                }
                self.status_message = format!("Deleted plan task {}.", resp.item.key);
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Creates a new `plan/tasks/<key>.md` task via `rpc_kind::PLAN_MUTATE`.
    pub fn create_plan_task(
        &mut self,
        key: String,
        title: String,
    ) -> Result<PlanListItem, SurfaceError> {
        let op = PlanMutationOp::CreateTask {
            key,
            title,
            kind: None,
            status: Some("todo".to_owned()),
            priority: Some("p2".to_owned()),
            epic: None,
            depends_on: Vec::new(),
            labels: Vec::new(),
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.selected_plan_key = Some(resp.item.key.clone());
                self.status_message = format!("Created plan task {}.", resp.item.key);
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Creates a numbered quick plan task via `rpc_kind::PLAN_MUTATE`.
    pub fn create_quick_plan_task(&mut self) -> Result<PlanListItem, SurfaceError> {
        let n = self.plan_task_counter;
        self.plan_task_counter = self.plan_task_counter.saturating_add(1);
        self.create_plan_task(format!("t-quick-{n}"), format!("Quick task {n}"))
    }

    /// Updates a plan task status via `rpc_kind::PLAN_MUTATE`.
    pub fn set_plan_task_status(
        &mut self,
        key: String,
        status: &str,
    ) -> Result<PlanListItem, SurfaceError> {
        let expected_blake3_hex = self
            .plan_items
            .iter()
            .find(|i| i.key == key)
            .map(|i| i.content_blake3_hex.clone());
        let op = PlanMutationOp::SetStatus {
            key,
            status: status.to_owned(),
            expected_blake3_hex,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!("Updated {} -> {}.", resp.item.key, resp.item.status);
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Adds a dependency edge (`blocker_key -> key`) via `rpc_kind::PLAN_MUTATE`.
    pub fn add_plan_dependency(
        &mut self,
        key: String,
        blocker_key: String,
    ) -> Result<PlanListItem, SurfaceError> {
        let op = PlanMutationOp::AddDep {
            key,
            blocker_key,
            expected_blake3_hex: None,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!(
                    "Added dependency on {} ({} total).",
                    resp.item.key,
                    resp.item.depends_on.len()
                );
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Removes a dependency edge (`blocker_key -> key`) via `rpc_kind::PLAN_MUTATE`.
    pub fn remove_plan_dependency(
        &mut self,
        key: String,
        blocker_key: String,
    ) -> Result<PlanListItem, SurfaceError> {
        let op = PlanMutationOp::RemoveDep {
            key,
            blocker_key,
            expected_blake3_hex: None,
        };
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::PlanMutate(op))?;
        match result {
            DesktopLiveResult::PlanMutated(resp) => {
                self.status_message = format!(
                    "Removed dependency on {} ({} total).",
                    resp.item.key,
                    resp.item.depends_on.len()
                );
                let _ = self.load_plan_graph();
                Ok(resp.item)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Toggles roadmap DAG flow direction between top-down (`TD`) and left-right (`LR`).
    pub fn toggle_plan_direction(&mut self) -> bool {
        self.plan_direction_lr = !self.plan_direction_lr;
        let layout = self
            .shell
            .plan_board
            .compute_layout(self.plan_direction_lr, &[]);
        self.plan_layout = Some(layout);
        self.status_message = if self.plan_direction_lr {
            "Roadmap layout: LR.".to_owned()
        } else {
            "Roadmap layout: TD.".to_owned()
        };
        self.plan_direction_lr
    }

    fn render_eval_tab(&self, _cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_theme().chrome();
        let can_promote = self.eval_gate.can_promote();
        let verdict = if can_promote {
            "PROMOTE READY"
        } else {
            "GATE BLOCKED"
        };
        let verdict_color = if can_promote {
            chrome.status_pass
        } else {
            chrome.status_fail
        };
        let mut rows = div().flex().flex_col().gap_1();
        if self.eval_gate.cases.is_empty() {
            rows = rows.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No eval cases recorded yet (fail-closed: GATE BLOCKED)."),
            );
        } else {
            for case in &self.eval_gate.cases {
                let tag = if case.passed { "PASS" } else { "FAIL" };
                rows = rows.child(
                    div()
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "[{tag}] {} ({}) — {}",
                            case.id, case.schema_name, case.detail
                        )),
                );
            }
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_1()
            .debug_selector(|| "eval-gate-panel".to_owned())
            .child(
                div()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .debug_selector(|| "eval-grammar-header".to_owned())
                    .child(format!(
                        "Grammar: {} | Digest: {} | Status: {}",
                        self.eval_gate.grammar_id,
                        self.eval_gate.schema_digest_hex,
                        self.eval_gate.status.label()
                    )),
            )
            .child(rows)
            .child(
                div()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(verdict_color))
                    .text_xs()
                    .text_color(rgba8_to_gpui(verdict_color))
                    .debug_selector(|| "eval-gate-verdict".to_owned())
                    .child(format!("{} | {verdict}", self.eval_gate.summary_badge())),
            )
    }

    fn render_roadmap_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let kiosk = self.shell.is_kiosk_tv();
        let node_count = self.shell.plan_board.nodes.len();
        let edge_count = self.shell.plan_board.edges.len();
        let cycle_count = self.plan_layout.as_ref().map_or(0, |l| l.cycle_edges);
        let dir_label = if self.plan_direction_lr {
            "Flow: LR"
        } else {
            "Flow: TD"
        };

        let mut toolbar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("roadmap-refresh")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Err(err) = this.load_plan_graph() {
                            this.status_message = format!("Roadmap load failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("Refresh Roadmap"),
            )
            .child(
                div()
                    .id("roadmap-direction")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.toggle_plan_direction();
                        cx.notify();
                    }))
                    .child(dir_label),
            )
            .child(
                div()
                    .id("roadmap-sync-events")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Err(err) = this.poll_swarm_events(16) {
                            this.status_message = format!("Event sync failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("Sync Events"),
            );
        if !kiosk {
            toolbar = toolbar.child(
                div()
                    .id("roadmap-new-task")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Err(err) = this.create_quick_plan_task() {
                            this.status_message = format!("Create task failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("+ New Task"),
            );
        }
        toolbar = toolbar.child(
            div()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_secondary))
                .child(format!("{node_count} nodes · {edge_count} edges")),
        );
        if cycle_count > 0 {
            toolbar = toolbar.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.status_fail))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.status_fail))
                    .child(format!("{cycle_count} cycle(s)")),
            );
        }

        let mut layers: BTreeMap<usize, Vec<&srx_kit::PlanNode>> = BTreeMap::new();
        if let Some(layout) = &self.plan_layout {
            for placed in &layout.nodes {
                if let Some(node) = self
                    .shell
                    .plan_board
                    .nodes
                    .iter()
                    .find(|n| n.id == placed.id)
                {
                    layers.entry(placed.layer).or_default().push(node);
                }
            }
        } else {
            for node in &self.shell.plan_board.nodes {
                layers.entry(0).or_default().push(node);
            }
        }

        let mut graph_container = if self.plan_direction_lr {
            div().flex().flex_row().gap_3()
        } else {
            div().flex().flex_col().gap_2()
        };
        if layers.is_empty() {
            graph_container = graph_container.child(
                div()
                    .p_3()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No roadmap loaded. Click Refresh Roadmap to query srxd."),
            );
        } else {
            for (layer_idx, nodes) in layers {
                let mut lane = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!("Layer {layer_idx}")),
                    );
                for node in nodes {
                    let badge_color = match node.status.as_str() {
                        "done" => rgba8_to_gpui(chrome.status_pass),
                        "blocked" | "failed" => rgba8_to_gpui(chrome.status_fail),
                        "in_progress" | "in-progress" | "in_review" | "in-review" | "active" => {
                            rgba8_to_gpui(chrome.status_info)
                        }
                        "backlog" => rgba8_to_gpui(chrome.status_warn),
                        _ => rgba8_to_gpui(chrome.fg_secondary),
                    };
                    let node_key = node.id.clone();
                    let is_selected = self.selected_plan_key.as_deref() == Some(node_key.as_str());
                    let border_col = if is_selected {
                        rgba8_to_gpui(chrome.accent_primary)
                    } else {
                        rgba8_to_gpui(chrome.border_subtle)
                    };
                    let click_key = node_key.clone();
                    lane = lane.child(
                        div()
                            .id(SharedString::from(format!("roadmap-node-{node_key}")))
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(border_col)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.select_plan_item(click_key.clone());
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .child(node.id.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(badge_color)
                                            .child(node.status.to_ascii_uppercase()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(node.label.clone()),
                            ),
                    );
                }
                graph_container = graph_container.child(lane);
            }
        }

        let mut edge_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child("Dependencies"),
            );
        if self.shell.plan_board.edges.is_empty() {
            edge_box = edge_box.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No dependency edges."),
            );
        } else {
            for edge in &self.shell.plan_board.edges {
                let color = if edge.cycle_conflict {
                    rgba8_to_gpui(chrome.status_fail)
                } else {
                    rgba8_to_gpui(chrome.fg_primary)
                };
                let label = if edge.cycle_conflict {
                    format!("{} --> {} [CYCLE]", edge.from, edge.to)
                } else {
                    format!("{} --> {}", edge.from, edge.to)
                };
                edge_box = edge_box.child(div().text_xs().text_color(color).child(label));
            }
        }

        let mut events_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child("Live Plan & Swarm Events"),
            );
        if self.shell.swarm_events.is_empty() {
            events_box = events_box.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No live events yet. Plan edits and swarm waves appear here."),
            );
        } else {
            for ev in self.shell.swarm_events.iter().rev().take(6) {
                let color = if ev.kind.starts_with("plan_") {
                    rgba8_to_gpui(chrome.accent_primary)
                } else {
                    rgba8_to_gpui(chrome.status_info)
                };
                events_box = events_box.child(div().text_xs().text_color(color).child(format!(
                    "#{} [{}] {} ({}) {}",
                    ev.seq, ev.kind, ev.task_key, ev.status, ev.summary
                )));
            }
        }

        let mermaid_text = self
            .plan_mermaid
            .as_deref()
            .unwrap_or("flowchart TD\n    %% Empty roadmap");
        let mermaid_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                    .child("Sanitized Mermaid Source"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child(mermaid_text.to_owned()),
            );

        let mut inspector = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle));
        if !kiosk && let Some(sel_key) = self.selected_plan_key.clone() {
            let sel_item = self.plan_items.iter().find(|i| i.key == sel_key);
            let mut status_row = div().flex().flex_row().flex_wrap().gap_1();
            for st in ["todo", "in_progress", "in_review", "done", "blocked"] {
                let k = sel_key.clone();
                let st_owned = st.to_owned();
                status_row = status_row.child(
                    div()
                        .id(SharedString::from(format!("roadmap-st-{sel_key}-{st}")))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Err(err) = this.set_plan_task_status(k.clone(), &st_owned) {
                                this.status_message = format!("Status update failed: {err}");
                            }
                            cx.notify();
                        }))
                        .child(st),
                );
            }
            let mut dep_row = div().flex().flex_row().flex_wrap().gap_1();
            for other in &self.plan_items {
                if other.key == sel_key {
                    continue;
                }
                let has_dep = sel_item.is_some_and(|s| s.depends_on.contains(&other.key));
                let k = sel_key.clone();
                let blocker = other.key.clone();
                let label = if has_dep {
                    format!("-dep {}", other.key)
                } else {
                    format!("+dep {}", other.key)
                };
                dep_row = dep_row.child(
                    div()
                        .id(SharedString::from(format!(
                            "roadmap-dep-{sel_key}-{}",
                            other.key
                        )))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(if has_dep {
                            rgba8_to_gpui(chrome.status_warn)
                        } else {
                            rgba8_to_gpui(chrome.border_subtle)
                        })
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = if has_dep {
                                this.remove_plan_dependency(k.clone(), blocker.clone())
                            } else {
                                this.add_plan_dependency(k.clone(), blocker.clone())
                            };
                            if let Err(err) = res {
                                this.status_message = format!("Dependency update failed: {err}");
                            }
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            let mut prio_row = div().flex().flex_row().flex_wrap().gap_1();
            for prio in ["p0", "p1", "p2", "p3"] {
                let k = sel_key.clone();
                let p_owned = prio.to_owned();
                prio_row = prio_row.child(
                    div()
                        .id(SharedString::from(format!("roadmap-prio-{sel_key}-{prio}")))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Err(err) =
                                this.update_plan_task(k.clone(), None, Some(p_owned.clone()), None)
                            {
                                this.status_message = format!("Priority update failed: {err}");
                            }
                            cx.notify();
                        }))
                        .child(prio),
                );
            }
            let del_key = sel_key.clone();
            prio_row = prio_row.child(
                div()
                    .id(SharedString::from(format!("roadmap-delete-{sel_key}")))
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.status_fail))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.status_fail))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(err) = this.delete_plan_task(del_key.clone()) {
                            this.status_message = format!("Delete failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("Delete Task"),
            );
            inspector = inspector
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(format!("Selected Task: {sel_key}")),
                )
                .child(status_row)
                .child(prio_row)
                .child(dep_row);
        }

        let mut preview_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child("Markdown Body Preview"),
            );
        if let Some(detail) = &self.selected_plan_detail {
            preview_box = preview_box
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(format!(
                            "{} [{}] ({}) {}",
                            detail.item.key,
                            detail.item.status,
                            detail.item.priority,
                            detail.item.title
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(if detail.body_markdown.is_empty() {
                            "No Markdown body content.".to_owned()
                        } else {
                            detail.body_markdown.clone()
                        }),
                );
        } else {
            preview_box = preview_box.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("Select a task to preview Markdown body."),
            );
        }

        let mut root = div().flex().flex_col().flex_1().gap_3().child(toolbar);
        if !kiosk && self.selected_plan_key.is_some() {
            root = root.child(inspector);
        }
        root.child(preview_box)
            .child(graph_container)
            .child(edge_box)
            .child(events_box)
            .child(mermaid_box)
    }

    fn render_diff_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let palette = self.shell.active_palette();
        let chrome = palette.chrome();
        let diff_tokens = palette.diff();
        let kiosk = self.shell.is_kiosk_tv();
        let hunks = &self.shell.diff_review.hunks;
        let selected_idx = self.selected_hunk_index;
        let scope_label = match self.shell.diff_review.scope {
            DiffScopeMode::LastTurnOnly => "Scope: Last Turn",
            DiffScopeMode::CumulativeUnreviewed => "Scope: All Unreviewed",
        };
        let has_toast = self.shell.diff_review.active_toast.is_some();

        let mut hunk_list = div()
            .flex()
            .flex_col()
            .gap_1()
            .w(px(240.0))
            .p_2()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle));
        if hunks.is_empty() {
            hunk_list = hunk_list.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No diff hunks loaded."),
            );
        } else {
            for (idx, hunk) in hunks.iter().enumerate() {
                let is_sel = idx == selected_idx;
                let bg = if is_sel {
                    rgba8_to_gpui(chrome.bg_selection)
                } else {
                    rgba8_to_gpui(chrome.bg_elevated)
                };
                let badge = if hunk.is_human_edit {
                    "[human]"
                } else {
                    "[agent]"
                };
                hunk_list = hunk_list.child(
                    div()
                        .id(SharedString::from(format!("hunk-{idx}")))
                        .p_2()
                        .rounded_sm()
                        .bg(bg)
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected_hunk_index = idx;
                            cx.notify();
                        }))
                        .child(format!("{badge} {}", hunk.path)),
                );
            }
        }

        let mut viewer = div()
            .flex()
            .flex_col()
            .flex_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle))
            .when(
                self.shell.font_profile().effective != DesktopFontProfile::SystemNative,
                |el| el.font_family(SharedString::from(self.shell.font_profile().mono_family)),
            );
        if let Some(hunk) = hunks.get(selected_idx) {
            for line in hunk.text.lines() {
                let (bg, fg) = if line.starts_with("@@") {
                    (
                        rgba8_to_gpui(diff_tokens.hunk_bg),
                        rgba8_to_gpui(diff_tokens.hunk_fg),
                    )
                } else if line.starts_with('+') {
                    (
                        rgba8_to_gpui(diff_tokens.add_bg),
                        rgba8_to_gpui(diff_tokens.add_fg),
                    )
                } else if line.starts_with('-') {
                    (
                        rgba8_to_gpui(diff_tokens.del_bg),
                        rgba8_to_gpui(diff_tokens.del_fg),
                    )
                } else {
                    (
                        rgba8_to_gpui(chrome.bg_recessed),
                        rgba8_to_gpui(chrome.fg_secondary),
                    )
                };
                viewer = viewer.child(
                    div()
                        .px_2()
                        .bg(bg)
                        .text_xs()
                        .text_color(fg)
                        .child(line.to_owned()),
                );
            }
        } else {
            viewer = viewer.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("Load a worktree diff to inspect changes."),
            );
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("btn-load-diff")
                            .px_3()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.load_selected_worktree_diff().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Load Worktree Diff"),
                    )
                    .child(
                        div()
                            .id("btn-daemon-diff")
                            .px_3()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this
                                    .load_selected_worktree_diff_via_daemon(false)
                                    .map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Daemon Diff"),
                    )
                    .child(
                        div()
                            .id("btn-daemon-diff-cached")
                            .px_3()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this
                                    .load_selected_worktree_diff_via_daemon(true)
                                    .map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Staged Diff"),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("btn-diff-scope")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_diff_scope();
                                    cx.notify();
                                }))
                                .child(scope_label),
                        )
                    })
                    .child(
                        div()
                            .id("btn-oc-diff-mode")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.oc.settings.diff_mode = this.oc.settings.diff_mode.toggle();
                                this.oc_persist_opencode_settings();
                                cx.notify();
                            }))
                            .child(format!("View: {}", self.oc.settings.diff_mode.label())),
                    )
                    .child(
                        div()
                            .id("btn-prev-hunk")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.select_prev_hunk();
                                cx.notify();
                            }))
                            .child("Prev"),
                    )
                    .child(
                        div()
                            .id("btn-next-hunk")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.select_next_hunk();
                                cx.notify();
                            }))
                            .child("Next"),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("btn-accept-hunk")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.status_pass))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.accept_selected_hunk();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Accept Hunk"),
                        )
                        .child(
                            div()
                                .id("btn-reject-hunk")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.status_warn))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.reject_selected_hunk();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Reject Hunk"),
                        )
                        .child(
                            div()
                                .id("btn-reject-all")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.status_fail))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.reject_all_agent_hunks();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Reject All Agent"),
                        )
                    })
                    .when(!kiosk && has_toast, |el| {
                        el.child(
                            div()
                                .id("btn-undo-reject")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.status_warn))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.undo_reject_all();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Undo Reject All"),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .gap_3()
                    .child(hunk_list)
                    .child(viewer),
            )
            .when(!self.oc.diff_comments.is_empty(), |el| {
                let mut panel = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!(
                                "Hash-Anchored Diff Comments ({})",
                                self.oc.diff_comments.len()
                            )),
                    );
                for c in self.oc.diff_comments.iter().take(12) {
                    let resolved = self.oc.resolved_comment_ids.contains(&c.annotation_id);
                    let cid = c.annotation_id.clone();
                    panel = panel.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(if resolved {
                                        chrome.status_pass
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .child(format!(
                                        "{}:{}-{} [{}]: {}{}",
                                        c.file_path,
                                        c.line_start,
                                        c.line_end,
                                        c.author,
                                        c.body,
                                        if resolved { " [resolved]" } else { "" }
                                    )),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("dc-res-{}", cid)))
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.oc_toggle_resolve_comment(cid.clone());
                                            cx.notify();
                                        }))
                                        .child(if resolved { "Reopen" } else { "Resolve" }),
                                )
                            }),
                    );
                }
                el.child(panel)
            })
    }

    fn render_approvals_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let approvals = &self.shell.live_state().approvals;
        let kiosk = self.shell.is_kiosk_tv();

        let mut list = div().flex().flex_col().gap_2();
        if approvals.is_empty() {
            list = list.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No approvals queued."),
            );
        } else {
            for item in approvals {
                let id_allow = item.id.clone();
                let id_deny = item.id.clone();
                let is_pending = item.status == "pending";
                list = list.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .p_3()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .child(item.title.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .child(format!("{} | {}", item.scope, item.status)),
                                ),
                        )
                        .when(!kiosk && is_pending, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("approve-{}", item.id)))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.status_pass))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res =
                                                    this.decide_approval(id_allow.clone(), true);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Approve"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("deny-{}", item.id)))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.status_fail))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res =
                                                    this.decide_approval(id_deny.clone(), false);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Deny"),
                                    ),
                            )
                        }),
                );
            }
        }
        let gates = &self.shell.live_state().gates;
        list = list.child(
            div()
                .mt_3()
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_primary))
                .child(format!("Decision Gates ({})", gates.len())),
        );
        if gates.is_empty() {
            list = list.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No decision gates queued."),
            );
        } else {
            for gate in gates {
                let is_open = gate.status == GateStatus::Open;
                let status_text = match (is_open, gate.decision.as_deref()) {
                    (true, _) => "open".to_owned(),
                    (false, Some(dec)) => format!("resolved ({dec})"),
                    (false, None) => "resolved".to_owned(),
                };
                let mut row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .p_3()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(gate.question.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                    .child(format!("{} | {status_text}", gate.run_id)),
                            ),
                    );
                if !kiosk && is_open {
                    let options: Vec<String> = if gate.options.is_empty() {
                        vec!["approve".to_owned(), "reject".to_owned()]
                    } else {
                        gate.options.iter().take(6).cloned().collect()
                    };
                    let mut btn_row = div().flex().flex_row().gap_2();
                    for (idx, opt) in options.into_iter().enumerate() {
                        let gate_id = gate.id.clone();
                        let decision = opt.clone();
                        let bg = if idx == 0 {
                            chrome.status_pass
                        } else {
                            chrome.status_fail
                        };
                        btn_row = btn_row.child(
                            div()
                                .id(SharedString::from(format!("gate-{}-{idx}", gate.id)))
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(bg))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.resolve_gate(gate_id.clone(), decision.clone());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(opt),
                        );
                    }
                    row = row.child(btn_row);
                }
                list = list.child(row);
            }
        }
        list
    }

    fn render_pairing_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let devices = &self.shell.live_state().paired_devices;
        let kiosk = self.shell.is_kiosk_tv();

        let mut list = div().flex().flex_col().gap_2();
        if devices.is_empty() {
            list = list.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No paired devices."),
            );
        } else {
            for dev in devices {
                let dev_id = dev.id.clone();
                let dev_id_approve = dev.id.clone();
                let (state_label, state_color) = if dev.revoked {
                    ("revoked", chrome.status_fail)
                } else if !dev.approved {
                    ("pending approval", chrome.status_warn)
                } else {
                    ("active", chrome.status_pass)
                };
                list = list.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .p_3()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .child(format!(
                                            "{} | {}",
                                            dev.surface,
                                            if kiosk {
                                                "[redacted]"
                                            } else {
                                                dev.ticket_code.as_str()
                                            }
                                        )),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(state_color))
                                        .child(state_label),
                                ),
                        )
                        .when(!kiosk && !dev.revoked, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_1()
                                    .when(!dev.approved, |row| {
                                        row.child(
                                            div()
                                                .id(SharedString::from(format!(
                                                    "approve-{}",
                                                    dev.id
                                                )))
                                                .px_2()
                                                .py_1()
                                                .rounded_sm()
                                                .bg(rgba8_to_gpui(chrome.status_pass))
                                                .text_xs()
                                                .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let res = this
                                                        .approve_pair(dev_id_approve.clone())
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Approve"),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("revoke-{}", dev.id)))
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.status_fail))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.fg_inverse))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.revoke_pair(dev_id.clone());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Revoke"),
                                    ),
                            )
                        }),
                );
            }
        }

        let qr_uri = self.oc.last_pair_qr_uri.clone().or_else(|| {
            devices
                .iter()
                .find(|d| !d.revoked)
                .map(|d| format!("sharbh://pair?code={}", d.ticket_code))
        });

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .when(!kiosk, |el| {
                el.child(
                    div().flex().flex_row().child(
                        div()
                            .id("btn-new-pair")
                            .px_3()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.create_pair_ticket();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("New Pair Ticket"),
                    ),
                )
            })
            .when(!kiosk && qr_uri.is_some(), |el| {
                let uri = qr_uri.unwrap_or_default();
                let mut qr_box = div()
                    .flex()
                    .flex_col()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!("Pairing QR preview: {uri}")),
                    );
                for row in crate::opencode_desk::OpenCodeDeskState::pairing_qr_rows(&uri) {
                    qr_box = qr_box.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(row),
                    );
                }
                el.child(qr_box)
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .child(format!(
                                "Remote Machines ({}) · OS Keyring · Zero CT-Log Leaks",
                                self.oc.machines.len()
                            )),
                    )
                    .when(self.oc.machines.is_empty(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                .child("Local srxd active. Add SSH, WSL, or Iroh machines via CLI or Settings -> Servers."),
                        )
                    })
                    .when(!self.oc.machines.is_empty(), |el| {
                        let mut mlist = div().flex().flex_col().gap_1();
                        for m in self.oc.machines.iter().take(8) {
                            mlist = mlist.child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!("{} [{}] {}", m.label, m.transport, m.host)),
                            );
                        }
                        el.child(mlist)
                    }),
            )
            .child(list)
    }

    fn render_proposals_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let kiosk = self.shell.is_kiosk_tv();
        let has_proposal = self.shell.proposal_review.is_some();

        let mut controls = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("btn-propose-dry-run")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.propose_plan_dry_run("desktop-review".to_owned());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Propose Dry-Run"),
            )
            .child(
                div()
                    .id("btn-propose-council")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this
                            .dispatch_swarm_slash("/hyperplan --dry-run --council desktop-council");
                        this.apply_action_status(res.map(|_| ()));
                        cx.notify();
                    }))
                    .child("Propose --council"),
            )
            .child(
                div()
                    .id("btn-work-dry-run")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res =
                            this.dispatch_swarm_slash("/work --dry-run --epic e-desktop t-work");
                        this.apply_action_status(res.map(|_| ()));
                        cx.notify();
                    }))
                    .child("Work Dry-Run"),
            )
            .child(
                div()
                    .id("btn-loop-dry-run")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this
                            .dispatch_swarm_slash("/loop --dry-run --verify cargo_check t-loop");
                        this.apply_action_status(res.map(|_| ()));
                        cx.notify();
                    }))
                    .child("Loop Dry-Run"),
            )
            .child(
                div()
                    .id("btn-query-map")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.query_workspace_map(String::new());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Query /map"),
            )
            .child(
                div()
                    .id("btn-poll-swarm-events")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.poll_swarm_events(16).map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Poll Swarm Events"),
            );

        if has_proposal {
            controls = controls
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("btn-apply-proposal")
                            .px_3()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.apply_active_proposal();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Apply Proposal"),
                    )
                })
                .child(
                    div()
                        .id("btn-discard-proposal")
                        .px_3()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.discard_active_proposal();
                            cx.notify();
                        }))
                        .child("Discard"),
                );
        }

        let proposal_panel = match &self.shell.proposal_review {
            Some(review) => {
                let selected_count = review.selected_count();
                let total_count = review.total_count();
                let mut card = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!(
                                        "Active Proposal: {total_count} entry(s), {selected_count} selected, {} tainted source(s)",
                                        review.batch.tainted_sources.len()
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id("plan-prop-all")
                                            .px_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.select_all_proposal_entries();
                                                cx.notify();
                                            }))
                                            .child("All"),
                                    )
                                    .child(
                                        div()
                                            .id("plan-prop-none")
                                            .px_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.clear_all_proposal_entries();
                                                cx.notify();
                                            }))
                                            .child("None"),
                                    )
                                    .child(
                                        div()
                                            .id("plan-prop-discard")
                                            .px_1()
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .text_color(rgba8_to_gpui(chrome.status_fail))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.discard_active_proposal();
                                                cx.notify();
                                            }))
                                            .child("Discard"),
                                    ),
                            ),
                    );
                for (idx, entry) in review.batch.entries.iter().take(32).enumerate() {
                    let checked = review.is_selected(idx);
                    let marker = if checked { "[x]" } else { "[ ]" };
                    let label = PlanProposalReviewModel::entry_label(entry);
                    card = card.child(
                        div()
                            .id(SharedString::from(format!("plan-prop-row-{idx}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_proposal_entry(idx);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .text_color(rgba8_to_gpui(if checked {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .child(marker),
                            )
                            .child(
                                div()
                                    .text_color(rgba8_to_gpui(if checked {
                                        chrome.fg_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .child(label),
                            ),
                    );
                }
                card
            }
            None => div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_muted))
                .child("No active proposal. Click Propose Dry-Run to stage a plan batch."),
        };

        let mut swarm_panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle));
        if self.last_work_dispatch.is_none()
            && self.last_loop_start.is_none()
            && self.shell.swarm_events.is_empty()
        {
            swarm_panel = swarm_panel.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child(
                        "No /work or /loop dispatch yet. Use Work Dry-Run, Loop Dry-Run, or Poll Swarm Events.",
                    ),
            );
        } else {
            if let Some(work) = &self.last_work_dispatch {
                swarm_panel = swarm_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Last /work: valid={} waves={} cap={} dry_run={}",
                            work.valid,
                            work.waves.len(),
                            work.concurrency_cap,
                            work.dry_run
                        )),
                );
            }
            if let Some(loop_resp) = &self.last_loop_start {
                swarm_panel = swarm_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Last /loop: task={} accepted={} gen={}/{} dry_run={}",
                            loop_resp.task_key,
                            loop_resp.accepted,
                            loop_resp.generation,
                            loop_resp.max_generations,
                            loop_resp.dry_run
                        )),
                );
            }
            if !self.shell.swarm_events.is_empty() {
                swarm_panel = swarm_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Swarm Push Events: {} buffered",
                            self.shell.swarm_events.len()
                        )),
                );
                for ev in self.shell.swarm_events.iter().rev().take(8) {
                    swarm_panel = swarm_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!(
                                "#{} [{}] {} ({}) {}",
                                ev.seq, ev.kind, ev.task_key, ev.status, ev.summary
                            )),
                    );
                }
            }
        }

        let mut map_panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle));
        match &self.last_map {
            Some(map) => {
                map_panel = map_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Workspace /map: {} | scanned={} | showing {} of {}",
                            map.completeness,
                            map.total_scanned,
                            map.nodes.len().min(12),
                            map.nodes.len()
                        )),
                );
                for node in map.nodes.iter().take(12) {
                    map_panel = map_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!("{} {}:{}", node.kind, node.file_path, node.line)),
                    );
                }
            }
            None => {
                map_panel = map_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No /map snapshot loaded yet. Click Query /map to inspect files."),
                );
            }
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(controls)
            .child(proposal_panel)
            .child(swarm_panel)
            .child(map_panel)
    }

    fn render_report_tab(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let kiosk = self.shell.is_kiosk_tv();
        let has_draft = self.active_report_draft.is_some();

        let mut controls = div().flex().flex_row().items_center().gap_2();
        if kiosk {
            controls = controls.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.status_warn))
                    .child("TV kiosk denies /report submission (INV-SURF-10)."),
            );
        } else {
            controls = controls.child(
                div()
                    .id("btn-draft-report")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let live = this.shell.live_state();
                        let repo_root = std::env::current_dir()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default();
                        let home_dir = std::env::var("HOME").unwrap_or_default();
                        let title = format!("Desktop diagnostic ({})", native_backend_label());
                        let body = format!(
                            "backend={} theme={} cvd_safe={} wt={} sess={} appr={} repo={} home={}",
                            native_backend_label(),
                            this.shell.theme_ref().slug(),
                            this.shell.is_cvd_safe(),
                            live.worktrees.len(),
                            live.sessions.len(),
                            live.pending_approval_count,
                            repo_root,
                            home_dir
                        );
                        let res = this
                            .draft_sanitized_report(title, body, &repo_root, &home_dir)
                            .map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Draft Diagnostic Report"),
            );
            if has_draft {
                controls = controls.child(
                    div()
                        .id("btn-clear-report")
                        .px_3()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_report_draft();
                            cx.notify();
                        }))
                        .child("Clear Draft"),
                );
            }
        }

        let preview = match (&self.active_report_draft, &self.active_report_validation) {
            (Some(draft), Some(validation)) => {
                let mut hex = String::with_capacity(64);
                for b in validation.body_sha256.0 {
                    let _ = write!(&mut hex, "{b:02x}");
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("Title: {}", draft.title)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(draft.rendered_body.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.status_pass))
                            .child(format!("body_sha256: {hex}")),
                    )
            }
            _ => div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .rounded_sm()
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(chrome.border_subtle))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_muted))
                .child("No active report draft. Click Draft Diagnostic Report to preview scrubbed metadata."),
        };

        let worker_controls = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("btn-worker-diag")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.refresh_worker_diagnostics();
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Refresh Workers"),
            )
            .child(
                div()
                    .id("btn-verify-self-test")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.run_verify_self_test().map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Verify Self-Test"),
            )
            .child(
                div()
                    .id("btn-relay-probe")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.run_relay_probe().map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Probe Relay"),
            )
            .child(
                div()
                    .id("btn-mcp-probe")
                    .px_3()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.border_subtle))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.run_mcp_probe(None).map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Probe MCP"),
            );

        let mut workers_panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded_sm()
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(chrome.border_subtle));
        let any_worker = self.last_index_status.is_some()
            || self.last_verify_status.is_some()
            || self.last_verify_self_test.is_some()
            || self.last_relay_status.is_some()
            || self.last_relay_probe.is_some()
            || self.last_mcp_status.is_some()
            || self.last_mcp_probe.is_some()
            || !self.last_mcp_grants.is_empty()
            || self.last_mcp_call.is_some();
        if !any_worker {
            workers_panel = workers_panel.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child("No worker diagnostics loaded yet. Click Refresh Workers."),
            );
        } else {
            if let Some(idx) = &self.last_index_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-index: found={} db={} chunks={} vecs={} ({})",
                            idx.worker_found, idx.db_present, idx.chunks, idx.vecs, idx.status_line
                        )),
                );
            }
            if let Some(ver) = &self.last_verify_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-verify: found={} cache_db={} advisory_db={}",
                            ver.worker_found, ver.cache_db_present, ver.advisory_db_present
                        )),
                );
            }
            if let Some(st) = &self.last_verify_self_test {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "verify self-test: ok={} ({} ms) {}",
                            st.ok, st.elapsed_ms, st.summary
                        )),
                );
            }
            if let Some(rel) = &self.last_relay_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-relay: found={} tier={:?} allowed={} paired={}",
                            rel.worker_found,
                            rel.egress_tier,
                            rel.relay_allowed,
                            rel.paired_devices
                        )),
                );
            }
            if let Some(probe) = &self.last_relay_probe {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "relay probe: ok={} tier={:?} {}",
                            probe.ok, probe.egress_tier, probe.summary
                        )),
                );
            }
            if let Some(mcp) = &self.last_mcp_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-mcp ({}): healthy={}/{} tools={}",
                            mcp.protocol_version,
                            mcp.healthy_count,
                            mcp.server_count,
                            mcp.total_tools
                        )),
                );
                for srv in mcp.servers.iter().take(6) {
                    let err_part = srv
                        .last_error
                        .as_deref()
                        .map(|e| format!(" err={e}"))
                        .unwrap_or_default();
                    let stderr_part = srv
                        .stderr_tail
                        .as_deref()
                        .map(|s| format!(" stderr={s}"))
                        .unwrap_or_default();
                    workers_panel = workers_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!(
                                "  - {} [{}] pinned={} tools={}{}{}",
                                srv.server_id,
                                srv.lifecycle,
                                srv.pinned,
                                srv.tool_count,
                                err_part,
                                stderr_part
                            )),
                    );
                }
                let readonly_kiosk = self.shell.is_kiosk_tv();
                for (idx, tool) in mcp.tools.iter().take(6).enumerate() {
                    let srv_id = tool.server_id.clone();
                    let tool_name = tool.name.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                .child(format!(
                                    "    tool {}/{}: {}",
                                    tool.server_id, tool.name, tool.description
                                )),
                        );
                    if !readonly_kiosk {
                        row = row.child(
                            div()
                                .id(gpui::SharedString::from(format!("btn-mcp-grant-{idx}")))
                                .px_2()
                                .py_0()
                                .rounded_sm()
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(chrome.border_subtle))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this
                                        .grant_mcp_tool(McpGrantReq {
                                            session_id: "desktop-session".to_owned(),
                                            server_id: srv_id.clone(),
                                            tool_name: tool_name.clone(),
                                            max_risk: Some(ActionRisk::ReadOnly),
                                            ttl_secs: Some(3_600),
                                        })
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Grant"),
                        );
                    }
                    workers_panel = workers_panel.child(row);
                }
            }
            if !self.last_mcp_grants.is_empty() {
                let readonly_kiosk = self.shell.is_kiosk_tv();
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!("MCP grants ({}):", self.last_mcp_grants.len())),
                );
                for (idx, grant) in self.last_mcp_grants.iter().take(6).enumerate() {
                    let sess_call = grant.session_id.clone();
                    let srv_call = grant.server_id.clone();
                    let tool_call = grant.tool_name.clone();
                    let sess_rev = grant.session_id.clone();
                    let srv_rev = grant.server_id.clone();
                    let tool_rev = grant.tool_name.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                .child(format!(
                                    "  - {} {}/{} ({:?})",
                                    grant.session_id,
                                    grant.server_id,
                                    grant.tool_name,
                                    grant.max_risk
                                )),
                        );
                    if !readonly_kiosk {
                        row = row.child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id(gpui::SharedString::from(format!("btn-mcp-call-{idx}")))
                                        .px_2()
                                        .py_0()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .call_mcp_tool(McpCallReq {
                                                    session_id: sess_call.clone(),
                                                    server_id: srv_call.clone(),
                                                    tool_name: tool_call.clone(),
                                                    arguments_json: Some("{}".to_owned()),
                                                    agent_mode: Some("build".to_owned()),
                                                    action_risk: None,
                                                    tainted_by_untrusted_read: false,
                                                    action_consumes_tainted_input: false,
                                                    human_approved: false,
                                                    expected_schema_digest_hex: None,
                                                })
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Call"),
                                )
                                .child(
                                    div()
                                        .id(gpui::SharedString::from(format!(
                                            "btn-mcp-revoke-{idx}"
                                        )))
                                        .px_2()
                                        .py_0()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(rgba8_to_gpui(chrome.border_subtle))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .revoke_mcp_tool(McpRevokeReq {
                                                    session_id: sess_rev.clone(),
                                                    server_id: Some(srv_rev.clone()),
                                                    tool_name: Some(tool_rev.clone()),
                                                })
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Revoke"),
                                ),
                        );
                    }
                    workers_panel = workers_panel.child(row);
                }
            }
            if let Some(call) = &self.last_mcp_call {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "last mcp call: ok={} {}/{} verdict={} redacted={} ({} ms) {}",
                            call.ok,
                            call.server_id,
                            call.tool_name,
                            call.policy_verdict,
                            call.redacted_secrets,
                            call.elapsed_ms,
                            call.result_json
                        )),
                );
            }
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(controls)
            .child(preview)
            .child(worker_controls)
            .child(workers_panel)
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
        let center = match self.active_tab {
            DesktopTab::Editor | DesktopTab::Sessions if self.outliner.active => div()
                .flex()
                .flex_col()
                .min_w_0()
                .min_h_0()
                .flex_1()
                .child(crate::gpui::outliner::render_outliner_stage(self, cx))
                .into_any_element(),
            DesktopTab::Editor | DesktopTab::Sessions
                if self.shell.layout.mode == WorkspaceMode::ThreadFirst =>
            {
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .min_h_0()
                    .flex_1()
                    .p_3()
                    .child(crate::gpui::thread::render_thread_stage(self, cx))
                    .into_any_element()
            }
            DesktopTab::Editor | DesktopTab::Sessions => {
                use crate::gpui::splits::{
                    ResizeHandle, render_horizontal_sash, render_vertical_sash,
                };
                let split_axis = self.center_split == CenterSplitMode::Stacked;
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
                stage = if split_axis {
                    stage.flex_col()
                } else {
                    stage.flex_row()
                };
                stage = stage.child(size_observer);
                let active_split = self.active_resize == Some(ResizeHandle::CenterSplit);
                match self.center_split {
                    CenterSplitMode::SideBySide => stage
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
                        ),
                    CenterSplitMode::Stacked => stage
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
                        ),
                    CenterSplitMode::CodeOnly => {
                        stage.child(crate::gpui::code::render_code_pane(self, cx))
                    }
                    CenterSplitMode::TerminalOnly => {
                        stage.child(crate::gpui::pty::render_terminal_pane(self, cx))
                    }
                }
                .into_any_element()
            }
            other => {
                let secondary = match other {
                    DesktopTab::Board => self.render_board_tab(cx).into_any_element(),
                    DesktopTab::Chat => self.render_chat_tab(cx).into_any_element(),
                    DesktopTab::Preview => self.render_preview_tab(cx).into_any_element(),
                    DesktopTab::Diff => self.render_diff_tab(cx).into_any_element(),
                    DesktopTab::Roadmap => self.render_roadmap_tab(cx).into_any_element(),
                    DesktopTab::Proposals => self.render_proposals_tab(cx).into_any_element(),
                    DesktopTab::Approvals => self.render_approvals_tab(cx).into_any_element(),
                    DesktopTab::Pairing => self.render_pairing_tab(cx).into_any_element(),
                    DesktopTab::Report => self.render_report_tab(cx).into_any_element(),
                    DesktopTab::Schedules => self.render_schedules_tab(cx).into_any_element(),
                    DesktopTab::Plugins => self.render_plugins_tab(cx).into_any_element(),
                    DesktopTab::Browser => self.render_browser_tab(cx).into_any_element(),
                    DesktopTab::Eval => self.render_eval_tab(cx).into_any_element(),
                    DesktopTab::Settings => self.render_settings_tab(cx).into_any_element(),
                    DesktopTab::Editor | DesktopTab::Sessions => div().into_any_element(),
                };
                let dock_label = match other {
                    DesktopTab::Diff
                    | DesktopTab::Approvals
                    | DesktopTab::Proposals
                    | DesktopTab::Roadmap => Some("Dock in Inspector"),
                    DesktopTab::Settings | DesktopTab::Pairing | DesktopTab::Report => {
                        Some("Open in Settings Overlay")
                    }
                    _ => None,
                };
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .min_h_0()
                    .flex_1()
                    .p_3()
                    .gap_2()
                    .child(
                        div()
                            .id("workbench-subview-header")
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .pb_2()
                            .border_b_1()
                            .border_color(rgba8_to_gpui(sash_line))
                            .child(
                                div()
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
                                            .rounded_sm()
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.select_tab(DesktopTab::Editor);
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
                                    ),
                            )
                            .when_some(dock_label, |el, label| {
                                el.child(
                                    div()
                                        .id("btn-dock-secondary-tab")
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.dock_secondary_tab_to_workbench(other);
                                            cx.notify();
                                        }))
                                        .child(label),
                                )
                            }),
                    )
                    .child(div().flex().flex_col().flex_1().min_h_0().child(secondary))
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
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                if this.update_resize(ev.position) {
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseUpEvent, _, cx| {
                    if this.finish_resize() {
                        cx.notify();
                    }
                }),
            )
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                let ks = &event.keystroke;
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

        let mut middle = div().flex().flex_row().flex_1().min_h_0().min_w_0();
        if !self.sidebar_collapsed {
            middle = middle
                .child(crate::gpui::rail::render_rail(self, cx))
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
        if self.inspector_open {
            middle = middle
                .child(crate::gpui::splits::render_vertical_sash(
                    "sash-inspector",
                    crate::gpui::splits::ResizeHandle::Inspector,
                    self.active_resize == Some(crate::gpui::splits::ResizeHandle::Inspector),
                    chrome.accent_primary,
                    sash_line,
                    cx,
                ))
                .child(crate::gpui::inspector::render_inspector(self, cx));
        } else if !matches!(self.active_tab, DesktopTab::Editor | DesktopTab::Sessions)
            && self.ag.aux_pane_open
        {
            middle = middle.child(self.render_aux_pane(cx));
        }

        let narrow_desktop = f32::from(window.bounds().size.width) < 768.0;
        if !self.distraction_free {
            root = root.child(crate::gpui::chrome::render_titlebar(
                self,
                window.is_fullscreen(),
                cx,
            ));
        }
        root = root.child(middle);
        if !self.distraction_free {
            root = root.child(crate::gpui::chrome::render_status_bar(
                self,
                narrow_desktop,
                cx,
            ));
        }

        if let Some(handle) = self.focus_handle.clone() {
            let entity = cx.entity();
            let bounds_cell = self.ime_state.bounds_cell();
            root = root.child(div().absolute().top_0().left_0().w_0().h_0().child(canvas(
                |_, _, _| {},
                move |bounds, (), window, cx| {
                    bounds_cell.set(Some(bounds));
                    window.handle_input(
                        &handle,
                        gpui::ElementInputHandler::new(bounds, entity.clone()),
                        cx,
                    );
                },
            )));
        }

        match self.shell.overlays.top() {
            Some(OverlayKind::ApprovalCard) => {
                root = root.child(crate::gpui::capsule::render_approval_capsule(self, cx));
            }
            Some(OverlayKind::Palette) => {
                root = root.child(crate::gpui::palette::render_palette(self, cx));
            }
            Some(OverlayKind::Modal) => {
                root = root.child(crate::gpui::palette::render_settings(self, cx));
            }
            Some(OverlayKind::MorphPopover) => {
                root = root.child(crate::gpui::palette::render_morph_popover(self, cx));
            }
            None if self.quota_panel.popover_open && !self.approval_capsule_open => {
                root = root.child(crate::gpui::palette::render_quota_popover(self, cx));
            }
            _ => {}
        }
        if self.pending_thread_join.is_some()
            && self.shell.overlays.top() != Some(OverlayKind::ApprovalCard)
        {
            root = root.child(crate::gpui::capsule::render_thread_join_capsule(self, cx));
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

/// Launches the native GPUI desktop window connected to optional `state_dir` and `workspace_root`.
#[cfg(feature = "gpui-native")]
pub fn run_native_window(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
) -> Result<(), String> {
    run_native_window_with_fonts(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        None,
    )
}

/// Launches the native GPUI desktop window and registers verified sidecar fonts when requested.
#[cfg(feature = "gpui-native")]
pub fn run_native_window_with_fonts(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
) -> Result<(), String> {
    run_native_window_with_morph(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        font_profile,
        srx_kit::BackdropMode::Auto,
        None,
    )
}

/// Resolves the creation-latched [`WindowBackgroundAppearance`] from [`srx_kit::BackdropMode`].
///
/// Never toggled mid-session to preserve Direct-to-Display fast paths (`ADR-0021`).
pub fn resolve_native_window_background(
    backdrop_mode: srx_kit::BackdropMode,
    refresh_mhz: u32,
    requested_profile: Option<srx_proto::FidelityProfile>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    supports_verified_backdrop_blur: bool,
) -> WindowBackgroundAppearance {
    if kiosk_tv || theme_id.is_high_contrast() || theme_id == ThemeId::ShunyaDark {
        return WindowBackgroundAppearance::Opaque;
    }
    let profile = requested_profile.unwrap_or(srx_proto::FidelityProfile::Flat);
    if srx_kit::resolve_backdrop_vibrancy(
        backdrop_mode,
        refresh_mhz,
        None,
        profile,
        supports_verified_backdrop_blur,
    ) {
        WindowBackgroundAppearance::Blurred
    } else {
        WindowBackgroundAppearance::Opaque
    }
}

fn map_gpui_thermal(state: ThermalState) -> srx_kit::ThermalLevel {
    match state {
        ThermalState::Nominal => srx_kit::ThermalLevel::Nominal,
        ThermalState::Fair => srx_kit::ThermalLevel::Fair,
        ThermalState::Serious => srx_kit::ThermalLevel::Serious,
        ThermalState::Critical => srx_kit::ThermalLevel::Critical,
    }
}

/// Launches the native GPUI desktop window with optional sidecar fonts, backdrop mode, and fidelity pin.
#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_with_morph(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
) -> Result<(), String> {
    run_native_window_with_morph_level(
        state_dir,
        workspace_root,
        kiosk_tv,
        theme_id,
        cvd_safe,
        font_profile,
        backdrop_mode,
        requested_profile,
        None,
    )
}

#[cfg(feature = "gpui-native")]
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_with_morph_level(
    state_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    kiosk_tv: bool,
    theme_id: ThemeId,
    cvd_safe: bool,
    font_profile: Option<String>,
    backdrop_mode: srx_kit::BackdropMode,
    requested_profile: Option<srx_proto::FidelityProfile>,
    requested_level_pct: Option<u8>,
) -> Result<(), String> {
    gpui_platform::application()
        .with_quit_mode(gpui::QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            crate::daemon::register_ui_main_thread();
            if std::env::var_os("SRX_STRICT_MAIN_THREAD_IPC").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                crate::daemon::set_strict_main_thread_ipc_guard(true);
            }
            let boot_started = std::time::Instant::now();
            let font_dirs = default_sidecar_font_dirs(std::env::current_exe().ok().as_deref());
            let requested_font_profile = font_profile.clone();
            let bounds = Bounds::centered(None, size(px(1360.0), px(860.0)), cx);
            let dir = state_dir.clone();
            let ws = workspace_root.clone();
            let ws_for_scan = workspace_root.clone();
            #[cfg(target_os = "macos")]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh")),
                appears_transparent: true,
                traffic_light_position: Some(point(px(14.0), px(14.0))),
            });
            #[cfg(not(target_os = "macos"))]
            let titlebar = Some(TitlebarOptions {
                title: Some(SharedString::from("Sharbh")),
                ..Default::default()
            });
            let initial_refresh_mhz = cx
                .active_display()
                .or_else(|| cx.primary_display())
                .and_then(|d| d.refresh_interval())
                .map(DesktopShell::refresh_mhz_from_interval)
                .unwrap_or(srx_kit::DEFAULT_REFRESH_MHZ);
            let window_background = resolve_native_window_background(
                backdrop_mode,
                initial_refresh_mhz,
                requested_profile,
                kiosk_tv,
                theme_id,
                cfg!(target_os = "macos"),
            );
            let opening = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(880.0), px(560.0))),
                    titlebar,
                    window_background,
                    ..Default::default()
                },
                move |window, cx| {
                    cx.new(|cx| {
                        let handle = cx.focus_handle();
                        // Boot Frame 0 immediately on SystemNative fonts; verify sidecars & scan off-thread.
                        let mut view = SharbhDesktopView::with_workspace_and_fonts_deferred(
                            dir,
                            ws,
                            kiosk_tv,
                            theme_id,
                            cvd_safe,
                            None,
                            &font_dirs,
                        );
                        view.restore_surface_preferences(srx_kit::read_user_global_surface_config());
                        if !kiosk_tv {
                            view.set_surface_config_path(
                                srx_kit::user_global_surface_config_path(),
                            );
                            let _ = view.shell.set_backdrop_mode(backdrop_mode, 0);
                            if let Some(profile) = requested_profile {
                                let pct =
                                    requested_level_pct.unwrap_or_else(|| profile.default_level_pct());
                                let _ = view
                                    .shell
                                    .set_morph_slider(false, pct, Some(profile), 0);
                            }
                        }
                        view.attach_native_platform_probes(window, cx);
                        view.set_focus_handle(handle.clone());
                        view.bootstrap_interactive_window();
                        let open_ms = boot_started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        view.shell.record_boot_phase_ms("window_open", open_ms);
                        window.focus(&handle, cx);
                        let bg_font_dirs = font_dirs.clone();
                        let bg_font_slug = requested_font_profile.clone();
                        let bg_ws = ws_for_scan.clone();
                        cx.spawn(async move |this: WeakEntity<SharbhDesktopView>, cx: &mut AsyncApp| {
                            // 1. Start persistent 3-lane DaemonWorker and queue initial Refresh (Lane 2).
                            let _ = this.update(cx, |this, cx| {
                                this.pending_deferred_sync = false;
                                this.start_daemon_worker(cx);
                                if this.shell.daemon_state_dir().is_some() {
                                    let _ = this.submit_daemon_action(
                                        DesktopLiveAction::Refresh,
                                        None,
                                        true,
                                    );
                                }
                                this.start_live_stream_loop(cx);
                                cx.notify();
                            });
                            // 2. Run bg_font_verify off-thread BEFORE workspace.rescan().
                            if let Some(slug) = bg_font_slug
                                && slug != "system-native"
                            {
                                let font_t0 = std::time::Instant::now();
                                let font_res = cx
                                    .background_executor()
                                    .spawn(async move {
                                        let resolved = resolve_desktop_font_profile(&slug, &bg_font_dirs);
                                        let raw_bytes = if resolved.sidecar_fonts.is_empty() {
                                            Ok(Vec::new())
                                        } else {
                                            load_verified_sidecar_font_bytes(&resolved)
                                        };
                                        (resolved, raw_bytes)
                                    })
                                    .await;
                                let verify_ms =
                                    font_t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                                let _ = this.update(cx, |this, cx| {
                                    let (mut resolved, raw_bytes) = font_res;
                                    if let Ok(bytes) = raw_bytes {
                                        if !bytes.is_empty() {
                                            let cows: Vec<Cow<'static, [u8]>> =
                                                bytes.into_iter().map(Cow::Owned).collect();
                                            if let Err(err) = cx.text_system().add_fonts(cows) {
                                                eprintln!(
                                                    "warning: sidecar font registration failed: {err}"
                                                );
                                                resolved = resolve_desktop_font_profile(
                                                    "system-native",
                                                    &[],
                                                );
                                            }
                                        }
                                    } else {
                                        resolved =
                                            resolve_desktop_font_profile("system-native", &[]);
                                    }
                                    this.shell.apply_resolved_font_profile(resolved);
                                    this.shell
                                        .record_boot_phase_ms("bg_font_verify", verify_ms);
                                    this.mark_region_dirty(PartRegion::MainStage);
                                    this.mark_region_dirty(PartRegion::TerminalDock);
                                    cx.notify();
                                });
                            }
                            // 3. Scan workspace off-thread after font verification.
                            if let Some(root) = bg_ws {
                                let scan_t0 = std::time::Instant::now();
                                let scan_res = cx
                                    .background_executor()
                                    .spawn(async move {
                                        crate::workspace::WorkspaceExplorer::scan_dir(&root)
                                    })
                                    .await;
                                let scan_ms =
                                    scan_t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                                let _ = this.update(cx, |this, cx| {
                                    match scan_res {
                                        Ok(files) => {
                                            let count = files.len();
                                            this.workspace.files = files;
                                            this.shell.boot_state.workspace_scan_deferred = false;
                                            if this.status_message.starts_with("No daemon path set.")
                                                || this.status_message.starts_with("Connecting")
                                            {
                                                this.status_message =
                                                    format!("Indexed {count} workspace files.");
                                            }
                                        }
                                        Err(err) => {
                                            this.status_message =
                                                format!("Workspace scan failed: {err}");
                                        }
                                    }
                                    this.shell.record_boot_phase_ms("workspace_scan", scan_ms);
                                    this.mark_region_dirty(PartRegion::WorkspaceRail);
                                    this.mark_region_dirty(PartRegion::MainStage);
                                    this.mark_region_dirty(PartRegion::StatusBar);
                                    cx.notify();
                                });
                            }
                        })
                        .detach();
                        view
                    })
                },
            );
            cx.spawn(async move |cx| {
                if let Err(err) = opening.await {
                    eprintln!("error: failed to open GPUI window: {err}");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.activate(true);
        });
    Ok(())
}

#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
fn scrub_mcp_text_bounded(text: &str, max_bytes: usize) -> String {
    use srx_policy::{LinearSecretMatcher, SecretMatcher};
    let (clean, _) = LinearSecretMatcher::new().redact(text);
    let stripped: String = clean
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if stripped.len() <= max_bytes {
        return stripped;
    }
    let mut end = max_bytes;
    while end > 0 && !stripped.is_char_boundary(end) {
        end -= 1;
    }
    stripped[..end].to_owned()
}

#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
fn scrub_mcp_grant_dto(mut grant: McpGrantDto) -> McpGrantDto {
    grant.session_id = scrub_mcp_text_bounded(&grant.session_id, 96);
    grant.server_id = scrub_mcp_text_bounded(&grant.server_id, 96);
    grant.tool_name = scrub_mcp_text_bounded(&grant.tool_name, 96);
    grant.schema_digest_hex = scrub_mcp_text_bounded(&grant.schema_digest_hex, 64);
    grant.tool_fingerprint_hex = scrub_mcp_text_bounded(&grant.tool_fingerprint_hex, 64);
    grant
}

#[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
fn scrub_mcp_call_resp(mut resp: McpCallResp) -> McpCallResp {
    resp.session_id = scrub_mcp_text_bounded(&resp.session_id, 96);
    resp.server_id = scrub_mcp_text_bounded(&resp.server_id, 96);
    resp.tool_name = scrub_mcp_text_bounded(&resp.tool_name, 96);
    resp.policy_verdict = scrub_mcp_text_bounded(&resp.policy_verdict, 64);
    resp.result_json = scrub_mcp_text_bounded(&resp.result_json, 4_096);
    resp.error = resp.error.take().map(|e| scrub_mcp_text_bounded(&e, 240));
    resp.stderr_tail = resp
        .stderr_tail
        .take()
        .map(|s| scrub_mcp_text_bounded(&s, 512));
    resp
}

#[cfg(test)]
#[path = "gpui/tests.rs"]
mod tests;

#[cfg(test)]
mod vscode_import_nofollow_tests {
    use super::*;

    #[test]
    fn passive_vscode_import_skips_oversize_files_and_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "srx-ui-vscode-hardened-{}-{nanos}",
            std::process::id()
        ));
        let vscode = root.join(".vscode");
        let _ = std::fs::create_dir_all(&vscode);

        let oversized = format!(
            "{{\"editor.minimap.enabled\": false, \"pad\": \"{}\"}}",
            "x".repeat((MAX_VSCODE_IMPORT_FILE_BYTES as usize) + 64)
        );
        std::fs::write(vscode.join("settings.json"), oversized)
            .unwrap_or_else(|e| panic!("write oversized settings: {e}"));

        let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
        view.workspace = WorkspaceWorkbenchState::new(Some(root.clone()));
        let summary = view
            .run_passive_vscode_import()
            .unwrap_or_else(|e| panic!("oversized passive import should skip file: {e}"));
        assert_eq!(summary.settings_imported, 0);

        #[cfg(unix)]
        {
            let outside = std::env::temp_dir().join(format!(
                "srx-ui-vscode-outside-{}-{nanos}",
                std::process::id()
            ));
            let _ = std::fs::create_dir_all(&outside);
            let ext_settings = outside.join("settings.json");
            let ext_tasks = outside.join("tasks.json");
            let ext_ws = outside.join("demo.code-workspace");
            std::fs::write(&ext_settings, "{\"editor.minimap.enabled\": false}\n")
                .unwrap_or_else(|e| panic!("write ext settings: {e}"));
            std::fs::write(&ext_tasks, "{\"tasks\": []}\n")
                .unwrap_or_else(|e| panic!("write ext tasks: {e}"));
            std::fs::write(&ext_ws, "{\"folders\": []}\n")
                .unwrap_or_else(|e| panic!("write ext workspace: {e}"));

            let _ = std::fs::remove_file(vscode.join("settings.json"));
            std::os::unix::fs::symlink(&ext_settings, vscode.join("settings.json"))
                .unwrap_or_else(|e| panic!("symlink settings: {e}"));
            std::os::unix::fs::symlink(&ext_tasks, vscode.join("tasks.json"))
                .unwrap_or_else(|e| panic!("symlink tasks: {e}"));
            std::os::unix::fs::symlink(&ext_ws, root.join("demo.code-workspace"))
                .unwrap_or_else(|e| panic!("symlink code-workspace: {e}"));

            let sym_summary = view
                .run_passive_vscode_import()
                .unwrap_or_else(|e| panic!("symlink passive import: {e}"));
            assert_eq!(sym_summary.settings_imported, 0);
            assert_eq!(sym_summary.tasks_detected, 0);
            assert_eq!(sym_summary.workspace_files_detected, 0);

            let link_root = outside.join("root-link");
            std::os::unix::fs::symlink(&root, &link_root)
                .unwrap_or_else(|e| panic!("symlink root: {e}"));
            view.workspace = WorkspaceWorkbenchState::new(Some(link_root));
            assert!(view.run_passive_vscode_import().is_err());

            let _ = std::fs::remove_dir_all(&outside);
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
