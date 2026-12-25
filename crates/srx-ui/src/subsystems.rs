//! Interactive Checkpoint `0G` IDE subsystem views inside `srx-ui`
//! (`FF-054`, `FF-055`, `FF-056`, `FF-095`, `FF-116`, `FF-153`, `FF-154`, `VER-SURF-68`).
//!
//! Includes:
//! - DAP Debug (`Variables`, `Watch`, `CallStack`, `Breakpoints`, `Disassembly`, scrubbed `DebugConsole`, `InlineValues`).
//! - Test Explorer (wrapping `srx_editor::TestExplorerModel` + failure peek + coverage gutter + continuous watch).
//! - Jupyter Notebooks (wrapping `srx_editor::NotebookDocument` + BLAKE3 trust gate + outline + variables).
//! - Out-of-process `srx-webview` IPC bridge, Simple Browser (`PreviewUrlGuard`), Visual PDF, Markdown scroll sync, and Media Carousel.
//! - `WASI 0.3` Plugins panel enforcing verified signatures and displaying declared capability grants.
//!
//! Keeps zero `srx-webview`, `libwebkit*`, `libgtk*`, `WebView2`, `wry`, or `tao` linkage inside `srx-ui`.

use crate::media::{MediaCapabilityToken, MediaStreamRegistry};
use crate::security::PreviewUrlGuard;
use serde::{Deserialize, Serialize};
use srx_editor::{
    FileCoverageSummary, KernelSpawnPlan, NotebookCellKind, NotebookDocument, NotebookTrustGrant,
    TestCaseNode, TestCaseStatus, TestExplorerModel,
};
use srx_kit::{PartRegion, SurfaceError};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::collections::BTreeMap;

/// Maximum entries retained in bounded debug console, watch, and plugin lists.
pub const MAX_SUBSYSTEM_DEBUG_CONSOLE_LINES: usize = 1_024;
/// Maximum breakpoints retained in [`DebugPanelState`].
pub const MAX_BREAKPOINTS: usize = 512;
/// Maximum watch expressions retained in [`DebugPanelState`].
pub const MAX_WATCH_EXPRESSIONS: usize = 128;
/// Maximum plugins displayed in [`PluginsPanelState`].
pub const MAX_PLUGINS_LISTED: usize = 256;
/// Maximum marketplace rows or shards retained in [`MarketplacePanelState`].
pub const MAX_MARKETPLACE_ROWS: usize = srx_proto::HUB_MAX_DISPLAY_SHARD_ROWS;
/// Maximum lines retained per output channel in [`OutputPanelState`].
pub const MAX_OUTPUT_PANEL_LINES: usize = 4_096;
/// Maximum UTF-8 bytes retained per output channel line.
pub const MAX_OUTPUT_PANEL_LINE_BYTES: usize = 4_096;
/// Maximum tasks retained in [`TasksPanelState`].
pub const MAX_UI_TASKS: usize = 256;
/// Maximum process entries retained in [`ProcessExplorerPanelState`].
pub const MAX_UI_PROCESSES: usize = 512;
const MAX_MARKETPLACE_QUERY_BYTES: usize = 256;
const MAX_MARKETPLACE_ID_BYTES: usize = 128;
const MAX_MARKETPLACE_SUMMARY_BYTES: usize = 512;
const MAX_WEBVIEW_OUTBOUND_QUEUE: usize = 256;
const MAX_BROWSER_HISTORY: usize = 256;
const MAX_OUTPUT_CHANNELS: usize = 64;

fn is_unsafe_ui_invisible(c: char) -> bool {
    c.is_control()
        || srx_icons::is_bidi_control(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn sanitize_market_text(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| !is_unsafe_ui_invisible(c))
        .collect();
    let (redacted, _) = LinearSecretMatcher::new().redact(&stripped);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let mut end = max_bytes;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

/// Sanitized read-only catalog entry rendered by [`MarketplacePanelState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceCatalogEntry {
    pub coordinate: String,
    pub id: String,
    pub class: String,
    pub version: String,
    pub summary: String,
    pub license_spdx: String,
    pub trust_tier: String,
    pub status: String,
    pub byte_size: u64,
    pub sha256: String,
    pub install_command: Option<String>,
}

/// Read-only federated Hub marketplace catalog panel state (`FF-173`, `FF-174`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarketplacePanelState {
    pub query: String,
    pub selected_shard: Option<String>,
    pub include_tombstone: bool,
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub source: String,
    pub total_matched: u32,
    pub shards: Vec<srx_proto::MarketShardInfoDto>,
    rows: Vec<MarketplaceCatalogEntry>,
}

impl MarketplacePanelState {
    /// Applies a verified `MARKET_SEARCH` (`0x0F81`) response with fail-closed sanitization.
    pub fn apply_search_response(&mut self, resp: &srx_proto::MarketSearchResp) {
        self.snapshot_version = resp.snapshot_version;
        self.revocation_epoch = resp.revocation_epoch;
        self.source = sanitize_market_text(&resp.source, 64);
        self.total_matched = resp.total_matched;
        self.shards = resp
            .shards
            .iter()
            .take(MAX_MARKETPLACE_ROWS)
            .map(|s| srx_proto::MarketShardInfoDto {
                shard_id: sanitize_market_text(&s.shard_id, MAX_MARKETPLACE_ID_BYTES),
                facet: sanitize_market_text(&s.facet, 64),
                page: s.page,
                row_count: s.row_count,
                gzip_bytes: s.gzip_bytes,
                sha256: sanitize_market_text(&s.sha256, 64),
            })
            .collect();
        self.rows = resp
            .rows
            .iter()
            .take(MAX_MARKETPLACE_ROWS)
            .map(|r| {
                let trust_tier = sanitize_market_text(&r.trust_tier, 32);
                let status = sanitize_market_text(&r.status, 32);
                let blocked_or_tombstone = trust_tier.trim().eq_ignore_ascii_case("blocked")
                    || status.trim().eq_ignore_ascii_case("tombstone");
                let install_command = if blocked_or_tombstone {
                    None
                } else {
                    r.install_command
                        .as_deref()
                        .map(|cmd| sanitize_market_text(cmd, MAX_MARKETPLACE_QUERY_BYTES))
                };
                MarketplaceCatalogEntry {
                    coordinate: sanitize_market_text(&r.coordinate, MAX_MARKETPLACE_QUERY_BYTES),
                    id: sanitize_market_text(&r.id, MAX_MARKETPLACE_ID_BYTES),
                    class: sanitize_market_text(&r.class, 64),
                    version: sanitize_market_text(&r.version, 64),
                    summary: sanitize_market_text(&r.summary, MAX_MARKETPLACE_SUMMARY_BYTES),
                    license_spdx: sanitize_market_text(&r.license_spdx, MAX_MARKETPLACE_ID_BYTES),
                    trust_tier,
                    status,
                    byte_size: r.byte_size,
                    sha256: sanitize_market_text(&r.sha256, 64),
                    install_command,
                }
            })
            .collect();
    }

    /// Applies a verified `MARKET_SHARD_LIST` (`0x0F82`) response.
    pub fn apply_shard_list(&mut self, resp: &srx_proto::MarketShardListResp) {
        self.snapshot_version = resp.snapshot_version;
        self.revocation_epoch = resp.revocation_epoch;
        self.shards = resp
            .shards
            .iter()
            .take(MAX_MARKETPLACE_ROWS)
            .map(|s| srx_proto::MarketShardInfoDto {
                shard_id: sanitize_market_text(&s.shard_id, MAX_MARKETPLACE_ID_BYTES),
                facet: sanitize_market_text(&s.facet, 64),
                page: s.page,
                row_count: s.row_count,
                gzip_bytes: s.gzip_bytes,
                sha256: sanitize_market_text(&s.sha256, 64),
            })
            .collect();
    }

    /// Returns all stored catalog entries.
    pub fn rows(&self) -> &[MarketplaceCatalogEntry] {
        &self.rows
    }

    /// Lists rows matching `query`, suppressing `tombstone` unless `include_tombstone` is set.
    pub fn visible_rows(&self) -> Vec<&MarketplaceCatalogEntry> {
        let q = self.query.trim().to_ascii_lowercase();
        self.rows
            .iter()
            .filter(|r| {
                self.include_tombstone || !r.status.trim().eq_ignore_ascii_case("tombstone")
            })
            .filter(|r| {
                q.is_empty()
                    || r.id.to_ascii_lowercase().contains(&q)
                    || r.coordinate.to_ascii_lowercase().contains(&q)
                    || r.summary.to_ascii_lowercase().contains(&q)
                    || r.class.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Builds a bounded `MarketSearchReq` from current browse controls.
    pub fn build_search_request(&self) -> srx_proto::MarketSearchReq {
        let query = sanitize_market_text(self.query.trim(), MAX_MARKETPLACE_QUERY_BYTES);
        let shard_id = self.selected_shard.as_deref().and_then(|raw| {
            let clean = sanitize_market_text(raw.trim(), MAX_MARKETPLACE_ID_BYTES);
            (!clean.is_empty()).then_some(clean)
        });
        srx_proto::MarketSearchReq {
            query,
            tap: None,
            class: None,
            facet: None,
            shard_id,
            limit: Some(MAX_MARKETPLACE_ROWS as u16),
            include_tombstone: self.include_tombstone,
        }
    }
}
/// Maximum PDF render zoom percentage (`400%`).
pub const MAX_PDF_ZOOM_PCT: u16 = 400;
/// Minimum PDF render zoom percentage (`25%`).
pub const MIN_PDF_ZOOM_PCT: u16 = 25;

/// DAP execution lifecycle status (`FF-056`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DebugSessionStatus {
    #[default]
    Idle,
    Running,
    Paused,
    Terminated,
}

/// Variable entry inside the DAP Variables view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugVariableEntry {
    pub scope: String,
    pub name: String,
    pub value: String,
    pub type_name: String,
}

/// Call stack frame shown in the DAP Call Stack view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugStackFrame {
    pub id: u32,
    pub name: String,
    pub path: String,
    pub line: u32,
}

/// Breakpoint kind covering line, conditional, hit-count, logpoint, exception, and function breakpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakpointKind {
    Line,
    Conditional { condition: String },
    HitCount { target: u32 },
    Logpoint { message: String },
    Exception { filter: String },
    Function { name: String },
}

/// Single breakpoint entry tracked inside [`DebugPanelState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiBreakpoint {
    pub id: u32,
    pub path: String,
    pub line: u32,
    pub enabled: bool,
    pub kind: BreakpointKind,
}

/// Disassembly instruction line shown in the DAP Disassembly view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmLine {
    pub address: u64,
    pub instruction: String,
    pub source_line: Option<u32>,
}

/// Inline value hint displayed next to a source line while paused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineDebugValue {
    pub line: u32,
    pub text: String,
}

/// Checks whether a watch expression appears mutating or credential-sensitive.
fn is_denied_watch_expr(expr: &str) -> bool {
    let cleaned: String = expr
        .chars()
        .filter(|&c| !is_unsafe_ui_invisible(c))
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    let trimmed = lower.trim();
    trimmed.is_empty()
        || trimmed.contains("std::process")
        || trimmed.contains("std::env")
        || trimmed.contains("std::fs")
        || trimmed.contains("command::new")
        || trimmed.contains("fs::remove")
        || trimmed.contains("fs::write")
        || trimmed.contains("env::var")
        || trimmed.contains("env!(")
        || trimmed.contains("secret")
        || trimmed.contains("password")
        || trimmed.contains("credential")
        || trimmed.contains("private_key")
        || trimmed.contains("bearer")
        || trimmed.contains("token")
        || trimmed.contains("api_key")
        || trimmed.contains("system(")
        || trimmed.contains("exec(")
}

/// Headless DAP debugger panel state (`FF-056`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugPanelState {
    pub status: DebugSessionStatus,
    pub variables: Vec<DebugVariableEntry>,
    pub watch_expressions: Vec<String>,
    pub call_stack: Vec<DebugStackFrame>,
    pub breakpoints: Vec<UiBreakpoint>,
    pub disassembly: Vec<DisasmLine>,
    pub console_lines: Vec<String>,
    pub inline_values: Vec<InlineDebugValue>,
    next_bp_id: u32,
}

impl DebugPanelState {
    /// Adds a breakpoint capped at [`MAX_BREAKPOINTS`].
    pub fn add_breakpoint(
        &mut self,
        path: impl Into<String>,
        line: u32,
        kind: BreakpointKind,
    ) -> Result<u32, SurfaceError> {
        if self.breakpoints.len() >= MAX_BREAKPOINTS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("breakpoint cap reached ({MAX_BREAKPOINTS})"),
            });
        }
        self.next_bp_id = self.next_bp_id.saturating_add(1);
        let id = self.next_bp_id;
        self.breakpoints.push(UiBreakpoint {
            id,
            path: path.into(),
            line,
            enabled: true,
            kind,
        });
        Ok(id)
    }

    /// Toggles a breakpoint's enabled state.
    pub fn toggle_breakpoint(&mut self, id: u32) -> bool {
        if let Some(bp) = self.breakpoints.iter_mut().find(|b| b.id == id) {
            bp.enabled = !bp.enabled;
            true
        } else {
            false
        }
    }

    /// Adds a watch expression, denying mutating or credential-sensitive expressions.
    pub fn add_watch(&mut self, expr: impl Into<String>) -> Result<(), SurfaceError> {
        let expr = expr.into();
        if is_denied_watch_expr(&expr) {
            return Err(SurfaceError::Platform(
                "watch expression denied by safety policy".to_owned(),
            ));
        }
        if self.watch_expressions.len() >= MAX_WATCH_EXPRESSIONS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("watch cap reached ({MAX_WATCH_EXPRESSIONS})"),
            });
        }
        self.watch_expressions.push(expr);
        Ok(())
    }

    /// Scrubs secrets using [`LinearSecretMatcher`] before appending to the debug console.
    pub fn append_console(&mut self, raw: &str) -> String {
        let matcher = LinearSecretMatcher::default();
        let (scrubbed, _) = matcher.redact(raw);
        if self.console_lines.len() >= MAX_SUBSYSTEM_DEBUG_CONSOLE_LINES {
            self.console_lines.remove(0);
        }
        self.console_lines.push(scrubbed.clone());
        scrubbed
    }
}

/// Failure peek diff displayed inline inside the Test Explorer (`FF-054`, `FF-153`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestPeekFailure {
    pub test_id: String,
    pub message: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

/// Test Explorer UI panel wrapping `srx_editor::TestExplorerModel` (`FF-054`, `FF-153`).
#[derive(Debug, Clone, Default)]
pub struct TestExplorerPanel {
    pub model: TestExplorerModel,
    pub filter_query: String,
    pub status_filter: Option<TestCaseStatus>,
    pub continuous_watch: bool,
    pub active_peek: Option<TestPeekFailure>,
    pub coverage_gutter: BTreeMap<String, BTreeMap<u32, u64>>,
}

impl TestExplorerPanel {
    /// Upserts a test case into the underlying [`TestExplorerModel`].
    pub fn upsert_case(&mut self, case: TestCaseNode) {
        self.model.upsert_case(case);
    }

    /// Updates coverage prefix tree from parsed summaries.
    pub fn set_coverage(&mut self, summaries: &[FileCoverageSummary]) {
        self.model.set_coverage(summaries);
    }

    /// Records line hit counts for a file's coverage gutter.
    pub fn set_file_gutter(&mut self, file_path: impl Into<String>, hits: BTreeMap<u32, u64>) {
        self.coverage_gutter.insert(file_path.into(), hits);
    }

    /// Opens an inline failure peek view.
    pub fn peek_failure(&mut self, failure: TestPeekFailure) {
        self.active_peek = Some(failure);
    }

    /// Returns filtered test cases honoring `status_filter` and `filter_query`.
    pub fn visible_cases(&self) -> Vec<&TestCaseNode> {
        self.model.filter(self.status_filter, &self.filter_query)
    }
}

/// Outline heading extracted from a [`NotebookDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookOutlineEntry {
    pub cell_index: usize,
    pub title: String,
    pub kind: NotebookCellKind,
}

/// Variable snapshot row shown in the Notebook Variables drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookVariableEntry {
    pub name: String,
    pub type_name: String,
    pub summary: String,
}

/// Jupyter Notebook UI panel wrapping `srx_editor::NotebookDocument` (`FF-055`, `FF-153`).
#[derive(Debug, Clone, Default)]
pub struct NotebookPanel {
    pub document: Option<NotebookDocument>,
    pub available_kernels: Vec<String>,
    pub selected_kernel: Option<String>,
    pub outline: Vec<NotebookOutlineEntry>,
    pub variables: Vec<NotebookVariableEntry>,
}

impl NotebookPanel {
    /// Parses an `.ipynb` document read-only and extracts its outline.
    pub fn open_ipynb(&mut self, raw: &str) -> Result<(), SurfaceError> {
        let doc = NotebookDocument::parse_ipynb(raw)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.outline = doc
            .cells
            .iter()
            .enumerate()
            .map(|(idx, cell)| {
                let first_line = cell
                    .source
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim_start_matches('#')
                    .trim();
                let title = if first_line.is_empty() {
                    format!("Cell {}", idx + 1)
                } else {
                    first_line.to_owned()
                };
                NotebookOutlineEntry {
                    cell_index: idx,
                    title,
                    kind: cell.kind,
                }
            })
            .collect();
        self.selected_kernel = Some(doc.kernel_name.clone());
        self.document = Some(doc);
        Ok(())
    }

    /// Authorizes kernel execution strictly through BLAKE3-pinned [`NotebookTrustGrant`].
    pub fn authorize_kernel(
        &self,
        grant: Option<&NotebookTrustGrant>,
        now_ns: u64,
    ) -> Result<KernelSpawnPlan, SurfaceError> {
        let Some(doc) = self.document.as_ref() else {
            return Err(SurfaceError::Platform("no notebook open".to_owned()));
        };
        doc.authorize_kernel_spawn(grant, now_ns)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }
}

/// Out-of-process `srx-webview` IPC envelope recorded without linking OS WebView libs (`FF-095`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebviewIpcEnvelope {
    pub panel_id: String,
    pub payload_json: String,
}

/// Out-of-process Webview bridge state (`DesktopShell::webview_count()` stays `0`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebviewPanelBridge {
    pub active_panel_id: Option<String>,
    pub outbound_queue: Vec<WebviewIpcEnvelope>,
    pub last_response_json: Option<String>,
}

impl WebviewPanelBridge {
    /// Queues a JSON IPC message for the isolated out-of-process `srx-webview` worker.
    pub fn send_json(&mut self, panel_id: impl Into<String>, payload_json: impl Into<String>) {
        let panel_id = sanitize_market_text(&panel_id.into(), MAX_MARKETPLACE_ID_BYTES);
        self.active_panel_id = Some(panel_id.clone());
        if self.outbound_queue.len() >= MAX_WEBVIEW_OUTBOUND_QUEUE {
            self.outbound_queue.remove(0);
        }
        self.outbound_queue.push(WebviewIpcEnvelope {
            panel_id,
            payload_json: payload_json.into(),
        });
    }

    /// Records a JSON response received from the out-of-process `srx-webview` worker.
    pub fn record_response(&mut self, response_json: impl Into<String>) {
        self.last_response_json = Some(response_json.into());
    }
}

/// Simple Browser URL state guarded by [`PreviewUrlGuard`] (`INV-GUI-07`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimpleBrowserState {
    pub current_url: Option<String>,
    pub history: Vec<String>,
}

impl SimpleBrowserState {
    /// Navigates only to worktree-isolated origins permitted by [`PreviewUrlGuard`].
    pub fn navigate(&mut self, url: &str) -> Result<String, SurfaceError> {
        let validated = PreviewUrlGuard::new().validate(url)?;
        self.current_url = Some(validated.clone());
        if self.history.len() >= MAX_BROWSER_HISTORY {
            self.history.remove(0);
        }
        self.history.push(validated.clone());
        Ok(validated)
    }
}

/// Visual PDF viewer pagination and zoom state (renders via out-of-process `srx-webview`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualPdfViewerState {
    pub path: Option<String>,
    pub current_page: u32,
    pub total_pages: u32,
    pub zoom_pct: u16,
}

impl Default for VisualPdfViewerState {
    fn default() -> Self {
        Self {
            path: None,
            current_page: 1,
            total_pages: 1,
            zoom_pct: 100,
        }
    }
}

impl VisualPdfViewerState {
    /// Opens a PDF metadata view clamped to valid page counts.
    pub fn open(&mut self, path: impl Into<String>, total_pages: u32) {
        self.path = Some(path.into());
        self.total_pages = total_pages.max(1);
        self.current_page = 1;
    }

    /// Navigates to `page`, clamped within `1..=total_pages`.
    pub fn goto_page(&mut self, page: u32) -> u32 {
        self.current_page = page.clamp(1, self.total_pages.max(1));
        self.current_page
    }

    /// Updates zoom percentage clamped to `25..=400`.
    pub fn set_zoom(&mut self, zoom_pct: u16) -> u16 {
        self.zoom_pct = zoom_pct.clamp(MIN_PDF_ZOOM_PCT, MAX_PDF_ZOOM_PCT);
        self.zoom_pct
    }
}

/// Bidirectional Markdown source-line <-> preview-anchor scroll sync state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarkdownScrollSyncState {
    pub enabled: bool,
    pub anchors: Vec<(u32, u32)>,
    pub active_source_line: u32,
    pub active_preview_y: u32,
}

impl MarkdownScrollSyncState {
    /// Syncs preview scroll Y from a source line using nearest anchor mapping.
    pub fn sync_from_source(&mut self, source_line: u32) -> u32 {
        self.active_source_line = source_line;
        if let Some((_, y)) = self
            .anchors
            .iter()
            .rev()
            .find(|(ln, _)| *ln <= source_line)
            .copied()
        {
            self.active_preview_y = y;
        }
        self.active_preview_y
    }

    /// Syncs source line from a preview scroll Y using nearest anchor mapping.
    pub fn sync_from_preview(&mut self, preview_y: u32) -> u32 {
        self.active_preview_y = preview_y;
        if let Some((ln, _)) = self
            .anchors
            .iter()
            .rev()
            .find(|(_, y)| *y <= preview_y)
            .copied()
        {
            self.active_source_line = ln;
        }
        self.active_source_line
    }
}

/// Single verified entry inside [`MediaCarouselState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaCarouselItem {
    pub label: String,
    pub token: MediaCapabilityToken,
}

/// Capability-gated media carousel (`srx-media://`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaCarouselState {
    items: Vec<MediaCarouselItem>,
    cursor: usize,
}

impl MediaCarouselState {
    /// Issues a capability token through `registry` and adds the item to the carousel.
    pub fn add_item(
        &mut self,
        registry: &mut MediaStreamRegistry,
        label: impl Into<String>,
        rel_path: &str,
        mime_type: &str,
        content_len: u64,
        expires_at_ms: u64,
    ) -> Result<(), SurfaceError> {
        let token = registry
            .issue_token(rel_path, mime_type, content_len, expires_at_ms)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.items.push(MediaCarouselItem {
            label: label.into(),
            token,
        });
        Ok(())
    }

    /// Advances to the next media item with wraparound.
    pub fn advance(&mut self) -> Option<&MediaCarouselItem> {
        if self.items.is_empty() {
            return None;
        }
        self.cursor = (self.cursor + 1) % self.items.len();
        self.items.get(self.cursor)
    }

    /// Returns the currently selected item.
    pub fn active(&self) -> Option<&MediaCarouselItem> {
        self.items.get(self.cursor)
    }

    /// Returns total carousel items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// UI metadata row for a `WASI 0.3` `srx-wasm`/`srx-wit` plugin (`FF-116`, `FF-154`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginListEntry {
    pub plugin_id: String,
    pub display_name: String,
    pub version: String,
    pub signature_verified: bool,
    pub installed: bool,
    pub enabled: bool,
    pub capabilities: Vec<String>,
    pub max_fuel: u64,
    pub max_memory_bytes: u64,
}

/// `WASI 0.3` Plugins panel enforcing verified manifests before install or enable (`FF-116`, `FF-154`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginsPanelState {
    pub query: String,
    plugins: Vec<PluginListEntry>,
}

impl PluginsPanelState {
    /// Adds a catalog entry capped at [`MAX_PLUGINS_LISTED`].
    pub fn register(&mut self, mut entry: PluginListEntry) -> Result<(), SurfaceError> {
        if !entry.signature_verified {
            entry.installed = false;
            entry.enabled = false;
        } else if !entry.installed {
            entry.enabled = false;
        }
        if let Some(existing) = self
            .plugins
            .iter_mut()
            .find(|p| p.plugin_id == entry.plugin_id)
        {
            *existing = entry;
            return Ok(());
        }
        if self.plugins.len() >= MAX_PLUGINS_LISTED {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("plugin list cap reached ({MAX_PLUGINS_LISTED})"),
            });
        }
        self.plugins.push(entry);
        Ok(())
    }

    /// Installs a plugin strictly when `signature_verified == true`.
    pub fn install(&mut self, plugin_id: &str) -> Result<(), SurfaceError> {
        let Some(p) = self.plugins.iter_mut().find(|x| x.plugin_id == plugin_id) else {
            return Err(SurfaceError::Platform(format!(
                "plugin not found: {plugin_id}"
            )));
        };
        if !p.signature_verified {
            return Err(SurfaceError::Platform(format!(
                "plugin signature verification required: {plugin_id}"
            )));
        }
        p.installed = true;
        p.enabled = true;
        Ok(())
    }

    /// Toggles enabled state on an installed, signature-verified plugin.
    pub fn set_enabled(&mut self, plugin_id: &str, enabled: bool) -> Result<(), SurfaceError> {
        let Some(p) = self.plugins.iter_mut().find(|x| x.plugin_id == plugin_id) else {
            return Err(SurfaceError::Platform(format!(
                "plugin not found: {plugin_id}"
            )));
        };
        if enabled && (!p.installed || !p.signature_verified) {
            return Err(SurfaceError::Platform(format!(
                "cannot enable unverified or uninstalled plugin: {plugin_id}"
            )));
        }
        p.enabled = enabled;
        Ok(())
    }

    /// Uninstalls a plugin and clears its enabled flag.
    pub fn uninstall(&mut self, plugin_id: &str) -> bool {
        if let Some(p) = self.plugins.iter_mut().find(|x| x.plugin_id == plugin_id) {
            p.installed = false;
            p.enabled = false;
            true
        } else {
            false
        }
    }

    /// Lists plugins matching `query`.
    pub fn visible_plugins(&self) -> Vec<&PluginListEntry> {
        let q = self.query.trim().to_ascii_lowercase();
        self.plugins
            .iter()
            .filter(|p| {
                q.is_empty()
                    || p.plugin_id.to_ascii_lowercase().contains(&q)
                    || p.display_name.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }
}

/// Severity level for [`OutputPanelLine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OutputLogLevel {
    Trace,
    #[default]
    Info,
    Warn,
    Error,
}

/// Sanitized single line inside an [`OutputPanelState`] channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputPanelLine {
    pub level: OutputLogLevel,
    pub text: String,
}

/// Bounded, secret-redacted multi-channel Output panel state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputPanelState {
    pub channels: BTreeMap<String, Vec<OutputPanelLine>>,
    pub active_channel: String,
    pub min_level: OutputLogLevel,
}

impl Default for OutputPanelState {
    fn default() -> Self {
        let mut channels = BTreeMap::new();
        channels.insert("Sharbh".to_owned(), Vec::new());
        Self {
            channels,
            active_channel: "Sharbh".to_owned(),
            min_level: OutputLogLevel::Trace,
        }
    }
}

impl OutputPanelState {
    /// Appends one sanitized, secret-redacted line capped at [`MAX_OUTPUT_PANEL_LINES`].
    pub fn append(&mut self, channel: &str, level: OutputLogLevel, message: &str) {
        let chan = sanitize_market_text(channel.trim(), 64);
        let requested_key = if chan.is_empty() {
            "Sharbh".to_owned()
        } else {
            chan
        };
        let key = if self.channels.contains_key(&requested_key)
            || self.channels.len() < MAX_OUTPUT_CHANNELS
        {
            requested_key
        } else {
            "Sharbh".to_owned()
        };
        let text = sanitize_market_text(message, MAX_OUTPUT_PANEL_LINE_BYTES);
        let buf = self.channels.entry(key.clone()).or_default();
        if buf.len() >= MAX_OUTPUT_PANEL_LINES {
            buf.remove(0);
        }
        buf.push(OutputPanelLine { level, text });
        if self.active_channel.is_empty() {
            self.active_channel = key;
        }
    }

    /// Returns visible lines for the active channel filtered by `min_level`.
    pub fn visible_lines(&self) -> Vec<&OutputPanelLine> {
        self.channels
            .get(&self.active_channel)
            .map(|lines| lines.iter().filter(|l| l.level >= self.min_level).collect())
            .unwrap_or_default()
    }
}

/// Declarative task row rendered inside the Tasks bottom drawer tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiTaskEntry {
    pub label: String,
    pub group: String,
    pub depends_on: Vec<String>,
    pub source: String,
    pub auto_run_denied: bool,
}

/// Fail-closed Tasks panel state respecting workspace trust.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TasksPanelState {
    pub tasks: Vec<UiTaskEntry>,
    pub workspace_trusted: bool,
}

impl TasksPanelState {
    /// Registers a task entry capped at [`MAX_UI_TASKS`].
    pub fn register(&mut self, mut entry: UiTaskEntry) -> Result<(), SurfaceError> {
        entry.label = sanitize_market_text(&entry.label, 128);
        entry.group = sanitize_market_text(&entry.group, 64);
        entry.source = sanitize_market_text(&entry.source, 64);
        entry.depends_on = entry
            .depends_on
            .iter()
            .map(|d| sanitize_market_text(d, 128))
            .filter(|d| !d.is_empty())
            .collect();
        if let Some(pos) = self.tasks.iter().position(|t| t.label == entry.label) {
            self.tasks[pos] = entry;
            return Ok(());
        }
        if self.tasks.len() >= MAX_UI_TASKS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("task list cap reached ({MAX_UI_TASKS})"),
            });
        }
        self.tasks.push(entry);
        Ok(())
    }

    /// Checks whether `label` is allowed to execute under current trust rules.
    pub fn can_run(&self, label: &str) -> Result<(), SurfaceError> {
        let Some(task) = self.tasks.iter().find(|t| t.label == label) else {
            return Err(SurfaceError::Platform(format!("task not found: {label}")));
        };
        if !self.workspace_trusted {
            return Err(SurfaceError::Platform(
                "workspace trust required to run tasks".to_owned(),
            ));
        }
        if task.auto_run_denied {
            return Err(SurfaceError::Platform(format!(
                "task '{label}' requires explicit review (imported auto-run denied)"
            )));
        }
        Ok(())
    }
}

/// Process row shown inside the Processes bottom drawer tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiProcessEntry {
    pub pid: u32,
    pub name: String,
    pub kind: String,
    pub protected_daemon: bool,
    pub rss_kib: u64,
}

/// Process explorer state blocking termination of protected daemon processes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessExplorerPanelState {
    pub processes: Vec<UiProcessEntry>,
}

impl ProcessExplorerPanelState {
    /// Registers or updates a process row capped at [`MAX_UI_PROCESSES`].
    pub fn upsert(&mut self, entry: UiProcessEntry) -> Result<(), SurfaceError> {
        if let Some(pos) = self.processes.iter().position(|p| p.pid == entry.pid) {
            self.processes[pos] = entry;
            return Ok(());
        }
        if self.processes.len() >= MAX_UI_PROCESSES {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("process list cap reached ({MAX_UI_PROCESSES})"),
            });
        }
        self.processes.push(entry);
        Ok(())
    }

    /// Terminates a non-protected process entry; rejects protected daemon PIDs.
    pub fn terminate(&mut self, pid: u32) -> Result<(), SurfaceError> {
        let Some(pos) = self.processes.iter().position(|p| p.pid == pid) else {
            return Err(SurfaceError::Platform(format!("process not found: {pid}")));
        };
        if self.processes[pos].protected_daemon {
            return Err(SurfaceError::Platform(format!(
                "refusing to terminate protected daemon process {pid}"
            )));
        }
        self.processes.remove(pos);
        Ok(())
    }
}

/// Multi-root workspace, active profile, and fail-closed Workspace Trust UI state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceTrustUiState {
    pub trusted: bool,
    pub roots: Vec<String>,
    pub active_profile: String,
    pub profiles: Vec<String>,
}

impl Default for WorkspaceTrustUiState {
    fn default() -> Self {
        Self {
            trusted: false,
            roots: Vec::new(),
            active_profile: "Default".to_owned(),
            profiles: vec![
                "Default".to_owned(),
                "Minimal".to_owned(),
                "Review".to_owned(),
            ],
        }
    }
}

/// Active out-of-process preview surface mode inside the code pane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreviewSurfaceMode {
    #[default]
    Markdown,
    Pdf,
    Media,
    Browser,
}

/// High-level action dispatched against [`IdeSubsystemsState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubsystemAction {
    DebugAddBreakpoint {
        path: String,
        line: u32,
        kind: BreakpointKind,
    },
    DebugAddWatch {
        expr: String,
    },
    DebugAppendConsole {
        line: String,
    },
    TestUpsertCase {
        case: TestCaseNode,
    },
    TestToggleWatch,
    NotebookOpenIpynb {
        raw_json: String,
    },
    WebviewSendJson {
        panel_id: String,
        payload_json: String,
    },
    BrowserNavigate {
        url: String,
    },
    PdfGotoPage {
        page: u32,
    },
    PluginInstall {
        plugin_id: String,
    },
    PluginSetEnabled {
        plugin_id: String,
        enabled: bool,
    },
    MarketplaceSetQuery {
        query: String,
    },
    MarketplaceSelectShard {
        shard_id: Option<String>,
    },
    OutputAppend {
        channel: String,
        level: OutputLogLevel,
        message: String,
    },
    TaskRegister(UiTaskEntry),
    WorkspaceSetTrusted(bool),
    WorkspaceAddRoot(String),
    ProfileSwitch(String),
    PreviewSetMode(PreviewSurfaceMode),
}

impl SubsystemAction {
    /// Returns `true` when this action mutates state (denied in TV kiosk mode).
    pub const fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::PdfGotoPage { .. }
                | Self::MarketplaceSetQuery { .. }
                | Self::MarketplaceSelectShard { .. }
        )
    }

    /// Returns the single [`PartRegion`] dirtied by this action (`0` uninvolved redraws).
    pub const fn target_region(&self) -> PartRegion {
        match self {
            Self::DebugAddBreakpoint { .. }
            | Self::DebugAddWatch { .. }
            | Self::DebugAppendConsole { .. }
            | Self::OutputAppend { .. }
            | Self::TaskRegister(_) => PartRegion::TerminalDock,
            Self::TestUpsertCase { .. }
            | Self::TestToggleWatch
            | Self::PluginInstall { .. }
            | Self::PluginSetEnabled { .. }
            | Self::MarketplaceSetQuery { .. }
            | Self::MarketplaceSelectShard { .. }
            | Self::WorkspaceSetTrusted(_)
            | Self::WorkspaceAddRoot(_)
            | Self::ProfileSwitch(_) => PartRegion::WorkspaceRail,
            Self::NotebookOpenIpynb { .. }
            | Self::WebviewSendJson { .. }
            | Self::BrowserNavigate { .. }
            | Self::PdfGotoPage { .. }
            | Self::PreviewSetMode(_) => PartRegion::MainStage,
        }
    }
}

/// Aggregated Checkpoint `0G` IDE subsystem views mounted on `DesktopShell`.
#[derive(Debug, Clone, Default)]
pub struct IdeSubsystemsState {
    pub debug: DebugPanelState,
    pub tests: TestExplorerPanel,
    pub notebook: NotebookPanel,
    pub webview_bridge: WebviewPanelBridge,
    pub simple_browser: SimpleBrowserState,
    pub pdf_viewer: VisualPdfViewerState,
    pub markdown_sync: MarkdownScrollSyncState,
    pub media_carousel: MediaCarouselState,
    pub plugins: PluginsPanelState,
    pub marketplace: MarketplacePanelState,
    pub output: OutputPanelState,
    pub tasks: TasksPanelState,
    pub processes: ProcessExplorerPanelState,
    pub workspace_trust: WorkspaceTrustUiState,
    pub preview_mode: PreviewSurfaceMode,
}

impl IdeSubsystemsState {
    /// Creates fresh subsystem state with zero child WebViews.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one [`SubsystemAction`] enforcing safety policies.
    pub fn apply(&mut self, action: SubsystemAction) -> Result<(), SurfaceError> {
        match action {
            SubsystemAction::DebugAddBreakpoint { path, line, kind } => {
                let _ = self.debug.add_breakpoint(path, line, kind)?;
            }
            SubsystemAction::DebugAddWatch { expr } => {
                self.debug.add_watch(expr)?;
            }
            SubsystemAction::DebugAppendConsole { line } => {
                let _ = self.debug.append_console(&line);
            }
            SubsystemAction::TestUpsertCase { case } => {
                self.tests.upsert_case(case);
            }
            SubsystemAction::TestToggleWatch => {
                self.tests.continuous_watch = !self.tests.continuous_watch;
            }
            SubsystemAction::NotebookOpenIpynb { raw_json } => {
                self.notebook.open_ipynb(&raw_json)?;
            }
            SubsystemAction::WebviewSendJson {
                panel_id,
                payload_json,
            } => {
                self.webview_bridge.send_json(panel_id, payload_json);
            }
            SubsystemAction::BrowserNavigate { url } => {
                let _ = self.simple_browser.navigate(&url)?;
            }
            SubsystemAction::PdfGotoPage { page } => {
                let _ = self.pdf_viewer.goto_page(page);
            }
            SubsystemAction::PluginInstall { plugin_id } => {
                self.plugins.install(&plugin_id)?;
            }
            SubsystemAction::PluginSetEnabled { plugin_id, enabled } => {
                self.plugins.set_enabled(&plugin_id, enabled)?;
            }
            SubsystemAction::MarketplaceSetQuery { query } => {
                self.marketplace.query = sanitize_market_text(&query, MAX_MARKETPLACE_QUERY_BYTES);
            }
            SubsystemAction::MarketplaceSelectShard { shard_id } => {
                self.marketplace.selected_shard = shard_id.and_then(|raw| {
                    let clean = sanitize_market_text(raw.trim(), MAX_MARKETPLACE_ID_BYTES);
                    (!clean.is_empty()).then_some(clean)
                });
            }
            SubsystemAction::OutputAppend {
                channel,
                level,
                message,
            } => {
                self.output.append(&channel, level, &message);
            }
            SubsystemAction::TaskRegister(entry) => {
                self.tasks.register(entry)?;
            }
            SubsystemAction::WorkspaceSetTrusted(trusted) => {
                self.workspace_trust.trusted = trusted;
                self.tasks.workspace_trusted = trusted;
            }
            SubsystemAction::WorkspaceAddRoot(root) => {
                let clean = sanitize_market_text(root.trim(), 256);
                if !clean.is_empty() && !self.workspace_trust.roots.contains(&clean) {
                    self.workspace_trust.roots.push(clean);
                }
            }
            SubsystemAction::ProfileSwitch(name) => {
                let clean = sanitize_market_text(name.trim(), 64);
                if !clean.is_empty() {
                    if !self.workspace_trust.profiles.contains(&clean) {
                        self.workspace_trust.profiles.push(clean.clone());
                    }
                    self.workspace_trust.active_profile = clean;
                }
            }
            SubsystemAction::PreviewSetMode(mode) => {
                self.preview_mode = mode;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod marketplace_tests {
    use super::{MAX_MARKETPLACE_ROWS, MarketplacePanelState, SubsystemAction};
    use crate::{DesktopShell, HeadlessDesktopBackend};
    use srx_icons::theme::ThemeId;
    use srx_kit::SurfaceError;
    use srx_proto::{MarketCatalogRowDto, MarketSearchResp, MarketShardInfoDto};

    #[test]
    fn marketplace_panel_sanitizes_caps_and_allows_kiosk_browse() {
        let mut rows = vec![
            MarketCatalogRowDto {
                coordinate: "hub/skills/active@1.0.0".to_owned(),
                id: "skills/active".to_owned(),
                class: "skill".to_owned(),
                version: "1.0.0".to_owned(),
                summary: "Clean\u{202E}\x07 summary".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "active".to_owned(),
                byte_size: 128,
                sha256: "aa".repeat(32),
                install_command: Some("srx plugin add hub/skills/active@1.0.0".to_owned()),
            },
            MarketCatalogRowDto {
                coordinate: "hub/skills/yanked@0.9.0".to_owned(),
                id: "skills/yanked".to_owned(),
                class: "skill".to_owned(),
                version: "0.9.0".to_owned(),
                summary: "Older release".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "yanked".to_owned(),
                byte_size: 64,
                sha256: "bb".repeat(32),
                install_command: Some("srx plugin add hub/skills/yanked@0.9.0".to_owned()),
            },
            MarketCatalogRowDto {
                coordinate: "hub/skills/blocked@0.1.0".to_owned(),
                id: "skills/blocked".to_owned(),
                class: "skill".to_owned(),
                version: "0.1.0".to_owned(),
                summary: "Blocked listing".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "blocked".to_owned(),
                status: "active".to_owned(),
                byte_size: 32,
                sha256: "cc".repeat(32),
                install_command: Some("srx plugin add hub/skills/blocked@0.1.0".to_owned()),
            },
            MarketCatalogRowDto {
                coordinate: "hub/skills/tomb@0.1.0".to_owned(),
                id: "skills/tomb".to_owned(),
                class: "skill".to_owned(),
                version: "0.1.0".to_owned(),
                summary: "Removed listing".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "tombstone".to_owned(),
                byte_size: 16,
                sha256: "dd".repeat(32),
                install_command: Some("srx plugin add hub/skills/tomb@0.1.0".to_owned()),
            },
        ];
        for i in 0..105 {
            rows.push(MarketCatalogRowDto {
                coordinate: format!("hub/skills/extra-{i}@1.0.0"),
                id: format!("skills/extra-{i}"),
                class: "skill".to_owned(),
                version: "1.0.0".to_owned(),
                summary: "Extra row".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "active".to_owned(),
                byte_size: 10,
                sha256: "ee".repeat(32),
                install_command: None,
            });
        }
        let resp = MarketSearchResp {
            tap: "hub".to_owned(),
            snapshot_version: 4,
            revocation_epoch: 2,
            total_matched: rows.len() as u32,
            rows,
            shards: vec![MarketShardInfoDto {
                shard_id: "skills-p0".to_owned(),
                facet: "skill".to_owned(),
                page: 0,
                row_count: 100,
                gzip_bytes: 512,
                sha256: "ff".repeat(32),
            }],
            source: "verified_display_shard".to_owned(),
        };

        let mut panel = MarketplacePanelState::default();
        panel.apply_search_response(&resp);
        assert_eq!(panel.rows().len(), MAX_MARKETPLACE_ROWS);
        assert_eq!(panel.rows()[0].summary, "Clean summary");
        assert!(panel.rows()[1].install_command.is_some());
        assert!(panel.rows()[2].install_command.is_none());
        assert!(panel.rows()[3].install_command.is_none());
        assert!(panel.visible_rows().iter().all(|r| r.status != "tombstone"));
        assert_eq!(panel.visible_rows().len(), MAX_MARKETPLACE_ROWS - 1);
        panel.include_tombstone = true;
        assert_eq!(panel.visible_rows().len(), MAX_MARKETPLACE_ROWS);

        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::SharbhDark,
        );
        assert!(
            kiosk
                .dispatch_subsystem_action(SubsystemAction::MarketplaceSetQuery {
                    query: "active\u{202E}".to_owned(),
                })
                .is_ok()
        );
        assert!(
            kiosk
                .dispatch_subsystem_action(SubsystemAction::MarketplaceSelectShard {
                    shard_id: Some(" skills-p0 ".to_owned()),
                })
                .is_ok()
        );
        assert_eq!(kiosk.subsystems().marketplace.query, "active");
        assert_eq!(
            kiosk.subsystems().marketplace.selected_shard.as_deref(),
            Some("skills-p0")
        );
        let req = kiosk.subsystems().marketplace.build_search_request();
        assert_eq!(req.query, "active");
        assert_eq!(req.shard_id.as_deref(), Some("skills-p0"));
        assert_eq!(req.limit, Some(MAX_MARKETPLACE_ROWS as u16));
        assert!(matches!(
            kiosk.dispatch_subsystem_action(SubsystemAction::TestToggleWatch),
            Err(SurfaceError::TvKioskReadOnly)
        ));
    }
}

#[cfg(test)]
mod subsystems_hardening_tests {
    use super::*;
    use srx_proto::{MarketCatalogRowDto, MarketSearchResp};

    #[test]
    fn marketplace_strips_install_on_mixed_case_and_invisible_blocked_or_tombstone() {
        let resp = MarketSearchResp {
            tap: "hub".to_owned(),
            snapshot_version: 1,
            revocation_epoch: 1,
            total_matched: 2,
            rows: vec![
                MarketCatalogRowDto {
                    coordinate: "hub/a@1".to_owned(),
                    id: "a".to_owned(),
                    class: "skill".to_owned(),
                    version: "1".to_owned(),
                    summary: "a".to_owned(),
                    license_spdx: "MIT".to_owned(),
                    trust_tier: "Block\u{200B}ed".to_owned(),
                    status: "active".to_owned(),
                    byte_size: 1,
                    sha256: "aa".repeat(32),
                    install_command: Some("srx plugin add hub/a@1".to_owned()),
                },
                MarketCatalogRowDto {
                    coordinate: "hub/b@1".to_owned(),
                    id: "b".to_owned(),
                    class: "skill".to_owned(),
                    version: "1".to_owned(),
                    summary: "b".to_owned(),
                    license_spdx: "MIT".to_owned(),
                    trust_tier: "signed_manifest".to_owned(),
                    status: "TOMB\u{E0001}STONE".to_owned(),
                    byte_size: 1,
                    sha256: "bb".repeat(32),
                    install_command: Some("srx plugin add hub/b@1".to_owned()),
                },
            ],
            shards: Vec::new(),
            source: "hub".to_owned(),
        };
        let mut panel = MarketplacePanelState::default();
        panel.apply_search_response(&resp);
        assert!(panel.rows()[0].install_command.is_none());
        assert!(panel.rows()[1].install_command.is_none());
        assert_eq!(panel.visible_rows().len(), 1);
    }

    #[test]
    fn plugins_register_disarms_unverified_and_watch_blocks_zwsp_bypass() {
        let mut plugins = PluginsPanelState::default();
        assert!(
            plugins
                .register(PluginListEntry {
                    plugin_id: "unverified".to_owned(),
                    display_name: "Bad".to_owned(),
                    version: "0.1.0".to_owned(),
                    signature_verified: false,
                    installed: true,
                    enabled: true,
                    capabilities: Vec::new(),
                    max_fuel: 100,
                    max_memory_bytes: 1024,
                })
                .is_ok()
        );
        let visible = plugins.visible_plugins();
        assert_eq!(visible.len(), 1);
        assert!(!visible[0].installed);
        assert!(!visible[0].enabled);

        let mut debug = DebugPanelState::default();
        assert!(debug.add_watch("my_sec\u{200B}ret_val").is_err());
        assert!(debug.add_watch("Command::new(\"sh\")").is_err());
        assert!(debug.add_watch("counter + 1").is_ok());
    }
}
