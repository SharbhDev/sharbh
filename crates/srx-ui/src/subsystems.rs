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
/// Maximum outbound IPC envelopes retained in [`WebviewPanelBridge`].
pub const MAX_WEBVIEW_OUTBOUND_QUEUE: usize = 256;
/// Maximum navigation entries retained in [`SimpleBrowserState`].
pub const MAX_BROWSER_HISTORY: usize = 256;
/// Maximum distinct output channels retained in [`OutputPanelState`].
pub const MAX_OUTPUT_CHANNELS: usize = 64;
const MAX_MARKETPLACE_QUERY_BYTES: usize = 256;
const MAX_MARKETPLACE_ID_BYTES: usize = 128;
const MAX_MARKETPLACE_SUMMARY_BYTES: usize = 512;

fn sanitize_market_text(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control() && !srx_icons::is_bidi_control(c) && !srx_policy::is_invisible_format(c)
        })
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

fn sanitize_tap_id(raw: &str) -> Option<String> {
    let clean = sanitize_market_text(raw.trim(), 64).to_ascii_lowercase();
    let bytes = clean.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
        || clean == srx_proto::HUB_DEFAULT_TAP_ID
    {
        return None;
    }
    Some(clean)
}

/// Read-only federated Hub marketplace catalog panel state (`FF-173`, `FF-174`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarketplacePanelState {
    pub query: String,
    pub selected_tap: Option<String>,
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
    /// Returns the active Trinity tap identifier (`"hub"` when unset).
    pub fn active_tap(&self) -> &str {
        self.selected_tap
            .as_deref()
            .unwrap_or(srx_proto::HUB_DEFAULT_TAP_ID)
    }

    /// Applies a verified `MARKET_SEARCH` (`0x0F81`) response with fail-closed sanitization.
    pub fn apply_search_response(&mut self, resp: &srx_proto::MarketSearchResp) {
        self.selected_tap = sanitize_tap_id(&resp.tap);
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
        let q = sanitize_market_text(&self.query, MAX_MARKETPLACE_QUERY_BYTES)
            .trim()
            .to_ascii_lowercase();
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
        srx_proto::MarketSearchReq {
            query: sanitize_market_text(self.query.trim(), MAX_MARKETPLACE_QUERY_BYTES),
            tap: self.selected_tap.as_deref().and_then(sanitize_tap_id),
            class: None,
            facet: None,
            shard_id: self
                .selected_shard
                .as_deref()
                .map(|s| sanitize_market_text(s.trim(), MAX_MARKETPLACE_ID_BYTES))
                .filter(|s| !s.is_empty()),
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
    let normalized: String = expr
        .chars()
        .filter(|&c| {
            !c.is_control() && !srx_icons::is_bidi_control(c) && !srx_policy::is_invisible_format(c)
        })
        .collect::<String>()
        .to_ascii_lowercase();
    let trimmed = normalized.trim();
    trimmed.is_empty()
        || trimmed.contains("std::process")
        || trimmed.contains("std::env")
        || trimmed.contains("env!")
        || trimmed.contains("std::fs")
        || trimmed.contains("command::new")
        || trimmed.contains("fs::remove")
        || trimmed.contains("fs::write")
        || trimmed.contains("env::var")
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
        let expr: String = expr
            .into()
            .chars()
            .filter(|&c| {
                !c.is_control()
                    && !srx_icons::is_bidi_control(c)
                    && !srx_policy::is_invisible_format(c)
            })
            .collect();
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

/// Selection scope for a confined `cargo test` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TestRunScope {
    All,
    FailedOnly,
    Single(String),
    Filter(String),
}

/// Live or completed `cargo test` run tracked inside [`TestExplorerPanel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTestRun {
    pub session_id: String,
    pub scope: TestRunScope,
    pub command_preview: String,
    pub alive: bool,
    pub exit_code: Option<i32>,
    pub passed_count: usize,
    pub failed_count: usize,
    pub ignored_count: usize,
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
    pub active_run: Option<ActiveTestRun>,
    pub last_run_scope: Option<TestRunScope>,
    output_carry: String,
    failure_capture_test: Option<String>,
    failure_capture_lines: Vec<String>,
}

const MAX_TEST_STREAM_CARRY_BYTES: usize = 4_096;
const MAX_TEST_DISCOVER_DEPTH: usize = 8;
const MAX_TEST_DISCOVER_FILES: usize = 512;
const MAX_TEST_SOURCE_FILE_BYTES: u64 = 512 * 1024;
const MAX_FAILED_FILTER_ARGS: usize = 64;

fn validate_cargo_test_filter(raw: &str) -> Result<String, SurfaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(SurfaceError::Platform(
            "test filter must be 1..=256 bytes".to_owned(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(SurfaceError::Platform(
            "test filter must not start with '-'".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || srx_icons::is_bidi_control(c)
            || srx_policy::is_invisible_format(c)
            || matches!(c, ';' | '|' | '&' | '`' | '$' | '"' | '\'' | '\\')
    }) {
        return Err(SurfaceError::Platform(
            "test filter contains forbidden characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for next in chars.by_ref() {
                        if next == '\x07' || (prev_esc && next == '\\') {
                            break;
                        }
                        prev_esc = next == '\x1b';
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => break,
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn discover_rust_files_walk(
    root: &std::path::Path,
    dir: &std::path::Path,
    depth: usize,
    files: &mut Vec<(String, std::path::PathBuf)>,
) {
    if depth > MAX_TEST_DISCOVER_DEPTH || files.len() >= MAX_TEST_DISCOVER_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut sorted = Vec::new();
    for entry in entries.flatten() {
        sorted.push(entry);
    }
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        if files.len() >= MAX_TEST_DISCOVER_FILES {
            break;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.file_type().is_dir() {
            if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
                continue;
            }
            discover_rust_files_walk(root, &path, depth.saturating_add(1), files);
        } else if meta.file_type().is_file()
            && meta.len() <= MAX_TEST_SOURCE_FILE_BYTES
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            files.push((rel_posix, path));
        }
    }
}

fn finalize_failure_peek(test_id: String, lines: Vec<String>) -> TestPeekFailure {
    let mut expected = None;
    let mut actual = None;
    for line in &lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("left:") {
            expected = Some(sanitize_market_text(rest.trim(), 256));
        } else if let Some(rest) = trimmed.strip_prefix("right:") {
            actual = Some(sanitize_market_text(rest.trim(), 256));
        }
    }
    let message = if lines.is_empty() {
        "Test failed.".to_owned()
    } else {
        sanitize_market_text(&lines.join(" | "), 512)
    };
    TestPeekFailure {
        test_id,
        message,
        expected,
        actual,
    }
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

    /// Updates the status filter (`None` shows all cases).
    pub fn set_status_filter(&mut self, filter: Option<TestCaseStatus>) {
        self.status_filter = filter;
    }

    /// Updates the substring filter query.
    pub fn set_filter_query(&mut self, query: impl Into<String>) {
        self.filter_query = query.into();
    }

    /// Dismisses any active failure peek panel.
    pub fn clear_peek(&mut self) {
        self.active_peek = None;
    }

    /// Looks up a test case by its stable `id`.
    pub fn find_case(&self, test_id: &str) -> Option<&TestCaseNode> {
        self.model
            .filter(None, "")
            .into_iter()
            .find(|c| c.id == test_id)
    }

    /// Passively discovers Rust tests across `workspace_root`, skipping symlinks and `target/`.
    pub fn discover_workspace_rust_tests(
        &mut self,
        workspace_root: &std::path::Path,
    ) -> Result<usize, SurfaceError> {
        if !workspace_root.is_dir() {
            return Err(SurfaceError::Platform(format!(
                "workspace root is not a directory: {}",
                workspace_root.display()
            )));
        }
        let mut files = Vec::new();
        discover_rust_files_walk(workspace_root, workspace_root, 0, &mut files);
        let mut total = 0usize;
        for (rel_posix, abs_path) in files {
            let Ok(bytes) = srx_sys::read_regular_file_capped(
                &abs_path,
                MAX_TEST_SOURCE_FILE_BYTES,
                "workspace Rust test source",
            ) else {
                continue;
            };
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            let discovered = discover_tests_in_source(&rel_posix, &text);
            for mut case in discovered {
                if let Some(existing) = self.find_case(&case.id) {
                    case.status = existing.status;
                    case.duration_ms = existing.duration_ms;
                }
                self.upsert_case(case);
                total = total.saturating_add(1);
            }
        }
        Ok(total)
    }

    /// Builds a direct `cargo test` [`srx_proto::SessionSpawnReq`] with explicit `argv`.
    pub fn build_cargo_test_spawn_request(
        &self,
        scope: &TestRunScope,
        workspace_root: &std::path::Path,
        worktree_id: Option<String>,
        cols: u16,
        rows: u16,
    ) -> Result<(srx_proto::SessionSpawnReq, String), SurfaceError> {
        let mut args = vec!["test".to_owned(), "--color".to_owned(), "never".to_owned()];
        match scope {
            TestRunScope::All => {}
            TestRunScope::Single(test_id) => {
                let Some(case) = self.find_case(test_id) else {
                    return Err(SurfaceError::Platform("test case not found".to_owned()));
                };
                let filter = validate_cargo_test_filter(&case.name)?;
                args.push(filter);
            }
            TestRunScope::Filter(query) => {
                let filter = validate_cargo_test_filter(query)?;
                args.push(filter);
            }
            TestRunScope::FailedOnly => {
                let mut seen = std::collections::BTreeSet::new();
                let mut failed_names = Vec::new();
                for case in self.model.filter(Some(TestCaseStatus::Failed), "") {
                    let clean = validate_cargo_test_filter(&case.name)?;
                    if seen.insert(clean.clone()) {
                        failed_names.push(clean);
                    }
                    if failed_names.len() >= MAX_FAILED_FILTER_ARGS {
                        break;
                    }
                }
                if failed_names.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no failed tests to rerun".to_owned(),
                    ));
                }
                args.push("--".to_owned());
                args.extend(failed_names);
            }
        }
        let preview = sanitize_market_text(&format!("cargo {}", args.join(" ")), 256);
        let req = srx_proto::SessionSpawnReq {
            worktree_id,
            cwd: Some(workspace_root.display().to_string()),
            program: Some("cargo".to_owned()),
            args,
            cols: Some(cols),
            rows: Some(rows),
        };
        Ok((req, preview))
    }

    /// Initializes streaming state for a newly spawned `cargo test` PTY session.
    pub fn begin_run(&mut self, session_id: String, scope: TestRunScope, command_preview: String) {
        let rerun_scope = match &scope {
            TestRunScope::FailedOnly => {
                let failed = self.model.filter(Some(TestCaseStatus::Failed), "");
                if failed.len() == 1 {
                    TestRunScope::Single(failed[0].id.clone())
                } else {
                    scope.clone()
                }
            }
            _ => scope.clone(),
        };
        self.active_run = Some(ActiveTestRun {
            session_id,
            scope,
            command_preview,
            alive: true,
            exit_code: None,
            passed_count: 0,
            failed_count: 0,
            ignored_count: 0,
        });
        self.last_run_scope = Some(rerun_scope);
        self.output_carry.clear();
        self.failure_capture_test = None;
        self.failure_capture_lines.clear();
        self.active_peek = None;
    }

    fn apply_parsed_case_status(&mut self, full_name: &str, status: TestCaseStatus) {
        let short_name = full_name.rsplit("::").next().unwrap_or(full_name);
        let existing_match = self
            .model
            .filter(None, "")
            .into_iter()
            .find(|c| {
                c.id == full_name
                    || c.name == full_name
                    || c.name == short_name
                    || c.id.ends_with(&format!("::{short_name}"))
            })
            .cloned();
        if let Some(mut case) = existing_match {
            case.status = status;
            self.upsert_case(case);
        } else {
            let suite = full_name
                .rsplit_once("::")
                .map(|(s, _)| s)
                .unwrap_or("cargo");
            self.upsert_case(TestCaseNode {
                id: full_name.to_owned(),
                suite: suite.to_owned(),
                name: short_name.to_owned(),
                file_path: String::new(),
                line: 0,
                status,
                duration_ms: 0,
            });
        }
    }

    fn process_output_line(&mut self, raw_line: &str) -> usize {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if self.failure_capture_test.is_some() {
            if trimmed == "failures:"
                || (trimmed.starts_with("---- ") && trimmed.ends_with(" ----"))
            {
                if let Some(test_id) = self.failure_capture_test.take() {
                    let lines = std::mem::take(&mut self.failure_capture_lines);
                    self.active_peek = Some(finalize_failure_peek(test_id, lines));
                }
            } else if !trimmed.is_empty() && self.failure_capture_lines.len() < 16 {
                self.failure_capture_lines
                    .push(sanitize_market_text(trimmed, 256));
                return 0;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("---- ")
            && let Some(name) = rest.strip_suffix(" stdout ----")
        {
            let clean = sanitize_market_text(name.trim(), 256);
            if !clean.is_empty() {
                self.failure_capture_test = Some(clean);
                self.failure_capture_lines.clear();
            }
            return 0;
        }
        if let Some(rest) = trimmed.strip_prefix("test ")
            && let Some((name, outcome_raw)) = rest.split_once(" ... ")
        {
            let full_name = name.trim();
            let outcome = outcome_raw.trim();
            let mapped = if outcome.starts_with("ok") {
                Some(TestCaseStatus::Passed)
            } else if outcome.starts_with("FAILED") {
                Some(TestCaseStatus::Failed)
            } else if outcome.starts_with("ignored") {
                Some(TestCaseStatus::Skipped)
            } else {
                None
            };
            if let Some(status) = mapped
                && !full_name.is_empty()
            {
                self.apply_parsed_case_status(full_name, status);
                if let Some(run) = self.active_run.as_mut() {
                    match status {
                        TestCaseStatus::Passed => {
                            run.passed_count = run.passed_count.saturating_add(1);
                        }
                        TestCaseStatus::Failed => {
                            run.failed_count = run.failed_count.saturating_add(1);
                        }
                        TestCaseStatus::Skipped => {
                            run.ignored_count = run.ignored_count.saturating_add(1);
                        }
                        TestCaseStatus::Unknown => {}
                    }
                }
                return 1;
            }
        }
        if let Some(full_name) = trimmed.strip_suffix(": test")
            && !full_name.is_empty()
            && !full_name.contains(' ')
            && self.find_case(full_name).is_none()
        {
            self.apply_parsed_case_status(full_name, TestCaseStatus::Unknown);
            return 1;
        }
        0
    }

    /// Streams raw PTY output from the active `cargo test` session into test case statuses.
    pub fn ingest_stream_chunk(
        &mut self,
        session_id: &str,
        chunk: &str,
        alive: bool,
        exit_code: Option<i32>,
    ) -> usize {
        if self
            .active_run
            .as_ref()
            .is_none_or(|run| run.session_id != session_id)
        {
            return 0;
        }
        let cleaned = strip_ansi_sequences(chunk);
        let mut combined = String::with_capacity(self.output_carry.len() + cleaned.len());
        combined.push_str(&self.output_carry);
        combined.push_str(&cleaned);
        self.output_carry.clear();

        let mut updates = 0usize;
        let parts: Vec<&str> = combined.split('\n').collect();
        let (complete, tail) = if combined.ends_with('\n') {
            (&parts[..], "")
        } else {
            let split = parts.len().saturating_sub(1);
            (&parts[..split], parts.last().copied().unwrap_or(""))
        };
        for line in complete {
            updates = updates.saturating_add(self.process_output_line(line));
        }
        if !alive {
            if !tail.is_empty() {
                updates = updates.saturating_add(self.process_output_line(tail));
            }
            if let Some(test_id) = self.failure_capture_test.take() {
                let lines = std::mem::take(&mut self.failure_capture_lines);
                self.active_peek = Some(finalize_failure_peek(test_id, lines));
            }
        } else if tail.len() <= MAX_TEST_STREAM_CARRY_BYTES {
            self.output_carry.push_str(tail);
        } else {
            let start = tail.len() - MAX_TEST_STREAM_CARRY_BYTES;
            let mut idx = start;
            while idx < tail.len() && !tail.is_char_boundary(idx) {
                idx += 1;
            }
            self.output_carry.push_str(&tail[idx..]);
        }
        if let Some(run) = self.active_run.as_mut() {
            run.alive = alive;
            run.exit_code = exit_code;
        }
        updates
    }
}

/// Discovers Rust, Python, and JS/TS tests in source text (capped at 128 cases).
pub fn discover_tests_in_source(rel_path: &str, text: &str) -> Vec<TestCaseNode> {
    const MAX_DISCOVERED_TESTS: usize = 128;
    let suite = std::path::Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("suite")
        .to_owned();
    let mut out = Vec::new();
    let mut pending_rust_test_attr = false;
    for (idx, raw_line) in text.lines().enumerate() {
        if out.len() >= MAX_DISCOVERED_TESTS {
            break;
        }
        let line = raw_line.trim();
        let line_1based = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);

        if line.starts_with("#[test]")
            || line.starts_with("#[tokio::test")
            || line.starts_with("#[rstest")
        {
            pending_rust_test_attr = true;
            continue;
        }
        if pending_rust_test_attr {
            if line.is_empty() || line.starts_with("#[") || line.starts_with("//") {
                continue;
            }
            let after_vis = line
                .strip_prefix("pub ")
                .unwrap_or(line)
                .strip_prefix("async ")
                .unwrap_or(line.strip_prefix("pub ").unwrap_or(line));
            if let Some(rest) = after_vis.strip_prefix("fn ") {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    out.push(TestCaseNode {
                        id: format!("{rel_path}::{name}"),
                        suite: suite.clone(),
                        name,
                        file_path: rel_path.to_owned(),
                        line: line_1based,
                        status: TestCaseStatus::Unknown,
                        duration_ms: 0,
                    });
                }
            }
            pending_rust_test_attr = false;
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("async def ")
            .or_else(|| line.strip_prefix("def "))
            && rest.starts_with("test_")
        {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                out.push(TestCaseNode {
                    id: format!("{rel_path}::{name}"),
                    suite: suite.clone(),
                    name,
                    file_path: rel_path.to_owned(),
                    line: line_1based,
                    status: TestCaseStatus::Unknown,
                    duration_ms: 0,
                });
            }
            continue;
        }

        for prefix in ["test(\"", "test('", "it(\"", "it('"] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let quote = if prefix.ends_with('"') { '"' } else { '\'' };
                if let Some((raw_name, _)) = rest.split_once(quote) {
                    let clean: String = raw_name
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(80)
                        .collect();
                    if !clean.is_empty() {
                        out.push(TestCaseNode {
                            id: format!("{rel_path}::{clean}"),
                            suite: suite.clone(),
                            name: clean,
                            file_path: rel_path.to_owned(),
                            line: line_1based,
                            status: TestCaseStatus::Unknown,
                            duration_ms: 0,
                        });
                    }
                }
                break;
            }
        }
    }
    out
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
    pub last_health: Option<srx_proto::WebviewHealthResp>,
}

impl WebviewPanelBridge {
    /// Queues a JSON IPC message for the isolated out-of-process `srx-webview` worker.
    pub fn send_json(&mut self, panel_id: impl Into<String>, payload_json: impl Into<String>) {
        let panel_id = panel_id.into();
        self.active_panel_id = Some(panel_id.clone());
        if self.outbound_queue.len() >= MAX_WEBVIEW_OUTBOUND_QUEUE {
            let drop_n = self.outbound_queue.len() - MAX_WEBVIEW_OUTBOUND_QUEUE + 1;
            self.outbound_queue.drain(0..drop_n);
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

    /// Drains queued outbound IPC envelopes in FIFO order.
    pub fn drain_outbound(&mut self) -> Vec<WebviewIpcEnvelope> {
        std::mem::take(&mut self.outbound_queue)
    }

    /// Probes live `srx-webview` health posture via `srxd` (`CMD_WEBVIEW_HEALTH`, `0x00CC`).
    pub fn probe_daemon_health(
        &mut self,
        state_dir: &std::path::Path,
    ) -> Result<srx_proto::WebviewHealthResp, SurfaceError> {
        let health =
            crate::daemon::UiDaemonBridge::new(state_dir.to_path_buf()).webview_health()?;
        self.last_health = Some(health.clone());
        if let Ok(raw) = serde_json::to_string(&health) {
            self.last_response_json = Some(raw);
        }
        Ok(health)
    }

    /// Requests a supervised `srx-webview` restart via `srxd` (`CMD_WEBVIEW_RESTART`, `0x00CD`).
    pub fn restart_via_daemon(
        &mut self,
        state_dir: &std::path::Path,
        reset_circuit_breaker: bool,
    ) -> Result<srx_proto::WebviewRestartResp, SurfaceError> {
        let resp = crate::daemon::UiDaemonBridge::new(state_dir.to_path_buf()).webview_restart(
            &srx_proto::WebviewRestartReq {
                reset_circuit_breaker,
            },
        )?;
        if let Ok(raw) = serde_json::to_string(&resp) {
            self.last_response_json = Some(raw);
        }
        Ok(resp)
    }
}

/// Simple Browser URL state guarded by [`PreviewUrlGuard`] (`INV-GUI-07`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimpleBrowserState {
    pub current_url: Option<String>,
    pub history: Vec<String>,
}

impl SimpleBrowserState {
    /// Navigates to worktree `.localhost` previews or non-vault public HTTPS origins.
    pub fn navigate(&mut self, url: &str) -> Result<String, SurfaceError> {
        self.navigate_browser(url, &[])
    }

    /// Navigates using `srx-webview`'s unified SSRF and vault-domain rules.
    pub fn navigate_browser(
        &mut self,
        url: &str,
        extra_vault_blocked: &[String],
    ) -> Result<String, SurfaceError> {
        let validated = PreviewUrlGuard::new().validate_browser_url(url, extra_vault_blocked)?;
        self.current_url = Some(validated.clone());
        if self.history.len() >= MAX_BROWSER_HISTORY {
            let drop_n = self.history.len() - MAX_BROWSER_HISTORY + 1;
            self.history.drain(0..drop_n);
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
    pub last_rendered_page: Option<u32>,
    pub last_rendered_width: u32,
    pub last_rendered_height: u32,
    pub last_rendered_blake3: Option<String>,
    pub os_handoff_required: bool,
}

impl Default for VisualPdfViewerState {
    fn default() -> Self {
        Self {
            path: None,
            current_page: 1,
            total_pages: 1,
            zoom_pct: 100,
            last_rendered_page: None,
            last_rendered_width: 0,
            last_rendered_height: 0,
            last_rendered_blake3: None,
            os_handoff_required: false,
        }
    }
}

impl VisualPdfViewerState {
    /// Opens a PDF metadata view clamped to valid page counts.
    pub fn open(&mut self, path: impl Into<String>, total_pages: u32) {
        self.path = Some(path.into());
        self.total_pages = total_pages.max(1);
        self.current_page = 1;
        self.last_rendered_page = None;
        self.last_rendered_width = 0;
        self.last_rendered_height = 0;
        self.last_rendered_blake3 = None;
        self.os_handoff_required = false;
    }

    /// Updates viewer page metadata from a daemon `CMD_MEDIA_RENDER_PREVIEW` response.
    pub fn apply_render_preview(
        &mut self,
        resp: &srx_proto::MediaRenderPreviewResp,
        page_index: usize,
    ) {
        self.path = Some(resp.rel_path.clone());
        if let Some(pc) = resp.page_count {
            self.total_pages = pc.max(1);
        }
        self.current_page = u32::try_from(page_index)
            .unwrap_or(u32::MAX)
            .saturating_add(1)
            .clamp(1, self.total_pages.max(1));
        self.os_handoff_required = resp.os_handoff_required;
        if !resp.os_handoff_required && resp.png_bytes > 0 {
            self.last_rendered_page = Some(self.current_page);
            self.last_rendered_width = resp.width;
            self.last_rendered_height = resp.height;
            self.last_rendered_blake3 = Some(resp.blake3_hex.clone());
        } else {
            self.last_rendered_page = None;
            self.last_rendered_width = 0;
            self.last_rendered_height = 0;
            self.last_rendered_blake3 = None;
        }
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

    /// Retreats to the previous media item with wraparound.
    pub fn retreat(&mut self) -> Option<&MediaCarouselItem> {
        if self.items.is_empty() {
            return None;
        }
        self.cursor = if self.cursor == 0 {
            self.items.len() - 1
        } else {
            self.cursor - 1
        };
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
    /// Adds or updates a catalog entry capped at [`MAX_PLUGINS_LISTED`].
    pub fn register(&mut self, mut entry: PluginListEntry) -> Result<(), SurfaceError> {
        entry.plugin_id = sanitize_market_text(entry.plugin_id.trim(), 128);
        entry.display_name = sanitize_market_text(entry.display_name.trim(), 128);
        if entry.plugin_id.is_empty() {
            return Err(SurfaceError::Platform(
                "plugin_id must be non-empty".to_owned(),
            ));
        }
        if !entry.signature_verified {
            entry.installed = false;
            entry.enabled = false;
        }
        if !entry.installed {
            entry.enabled = false;
        }
        if let Some(pos) = self
            .plugins
            .iter()
            .position(|p| p.plugin_id == entry.plugin_id)
        {
            self.plugins[pos] = entry;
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
        let key = if chan.is_empty() {
            "Sharbh".to_owned()
        } else {
            chan
        };
        let text = sanitize_market_text(message, MAX_OUTPUT_PANEL_LINE_BYTES);
        if !self.channels.contains_key(&key) && self.channels.len() >= MAX_OUTPUT_CHANNELS {
            let evict = self
                .channels
                .keys()
                .find(|k| k.as_str() != "Sharbh" && *k != &self.active_channel)
                .or_else(|| self.channels.keys().find(|k| *k != &self.active_channel))
                .cloned();
            if let Some(evict_key) = evict {
                self.channels.remove(&evict_key);
            }
        }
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
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

impl UiTaskEntry {
    /// Converts a validated kernel [`srx_kernel::TaskSpec`] into a UI task entry.
    pub fn from_kernel_spec(spec: &srx_kernel::TaskSpec, source: &str) -> Self {
        let group = match spec.group {
            srx_kernel::TaskGroup::Build => "build",
            srx_kernel::TaskGroup::Test => "test",
            srx_kernel::TaskGroup::Clean => "clean",
            srx_kernel::TaskGroup::None => "task",
        };
        Self {
            label: spec.label.clone(),
            group: group.to_owned(),
            depends_on: spec.depends_on.clone(),
            source: source.to_owned(),
            auto_run_denied: spec.auto_run_denied,
            command: spec.command.clone(),
            args: spec.args.clone(),
            cwd: spec.cwd.clone(),
        }
    }

    /// Formats a bounded display preview of the executable and arguments.
    pub fn command_preview(&self) -> String {
        if self.command.trim().is_empty() {
            return String::new();
        }
        let mut parts = Vec::with_capacity(self.args.len().saturating_add(1));
        parts.push(self.command.as_str());
        for arg in &self.args {
            parts.push(arg.as_str());
        }
        sanitize_market_text(&parts.join(" "), 256)
    }
}

/// Trust confirmation prompt surfaced before launching an untrusted or unreviewed task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTrustPrompt {
    pub task_label: String,
    pub command_preview: String,
    pub reason: String,
}

/// Outcome returned when attempting to start a task from [`TasksPanelState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskRunRequestOutcome {
    PromptRequired(TaskTrustPrompt),
    Authorized(UiTaskEntry),
}

/// Recorded execution bound to a live or exited `srxd` PTY session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTaskRun {
    pub task_label: String,
    pub session_id: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub alive: bool,
    pub exit_code: Option<i32>,
}

fn read_regular_task_manifest_capped(
    path: &std::path::Path,
) -> Result<Option<String>, SurfaceError> {
    use std::io::Read;
    let Some(file) = srx_sys::open_regular_read_nofollow_if_exists(path).map_err(|err| {
        SurfaceError::Platform(format!(
            "failed to open task manifest {}: {err}",
            path.display()
        ))
    })?
    else {
        return Ok(None);
    };
    let cap = srx_kernel::MAX_TASKS_MANIFEST_BYTES as u64;
    let fmeta = file.metadata().map_err(|err| {
        SurfaceError::Platform(format!(
            "failed to stat task manifest {}: {err}",
            path.display()
        ))
    })?;
    if fmeta.len() > cap {
        return Err(SurfaceError::Platform(format!(
            "task manifest exceeds {cap} bytes: {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            SurfaceError::Platform(format!(
                "failed to read task manifest {}: {err}",
                path.display()
            ))
        })?;
    if buf.len() as u64 > cap {
        return Err(SurfaceError::Platform(format!(
            "task manifest exceeds {cap} bytes: {}",
            path.display()
        )));
    }
    String::from_utf8(buf).map(Some).map_err(|err| {
        SurfaceError::Platform(format!(
            "task manifest is not valid UTF-8 {}: {err}",
            path.display()
        ))
    })
}

fn check_non_symlink_dir(path: &std::path::Path) -> Result<bool, SurfaceError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(SurfaceError::Platform(format!(
            "refusing symlinked task directory: {}",
            path.display()
        ))),
        Ok(m) => Ok(m.file_type().is_dir()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(SurfaceError::Platform(format!(
            "failed to stat task directory {}: {err}",
            path.display()
        ))),
    }
}

fn validate_task_cwd_field(raw: &str) -> Result<String, SurfaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1_024 {
        return Err(SurfaceError::Platform(
            "task cwd must be 1..=1024 bytes".to_owned(),
        ));
    }
    if trimmed.contains(['\0', '\\'])
        || trimmed.chars().any(|c| {
            c.is_control() || srx_icons::is_bidi_control(c) || srx_policy::is_invisible_format(c)
        })
    {
        return Err(SurfaceError::Platform(
            "task cwd contains forbidden characters".to_owned(),
        ));
    }
    for comp in std::path::Path::new(trimmed).components() {
        if matches!(
            comp,
            std::path::Component::ParentDir | std::path::Component::Prefix(_)
        ) {
            return Err(SurfaceError::Platform(
                "task cwd must not contain parent traversal or prefix".to_owned(),
            ));
        }
    }
    Ok(trimmed.to_owned())
}

/// Fail-closed Tasks panel state respecting workspace trust.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TasksPanelState {
    pub tasks: Vec<UiTaskEntry>,
    pub workspace_trusted: bool,
    pub pending_trust_prompt: Option<TaskTrustPrompt>,
    pub runs: Vec<UiTaskRun>,
    pub active_task_session_id: Option<String>,
}

impl TasksPanelState {
    /// Registers or updates a task entry capped at [`MAX_UI_TASKS`].
    pub fn register(&mut self, mut entry: UiTaskEntry) -> Result<(), SurfaceError> {
        entry.label = sanitize_market_text(&entry.label, 128);
        entry.group = sanitize_market_text(&entry.group, 64);
        entry.source = sanitize_market_text(&entry.source, 64);
        entry.command = sanitize_market_text(entry.command.trim(), 512);
        entry.args = entry
            .args
            .iter()
            .take(srx_kernel::MAX_TASK_ARGS)
            .map(|a| sanitize_market_text(a, 4_096))
            .collect();
        entry.cwd = match entry.cwd.take() {
            Some(raw) if !raw.trim().is_empty() => Some(validate_task_cwd_field(&raw)?),
            _ => None,
        };
        entry.depends_on = entry
            .depends_on
            .iter()
            .map(|d| sanitize_market_text(d, 128))
            .filter(|d| !d.is_empty())
            .take(64)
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

    /// Passively loads `.srx/tasks.toml` and `.vscode/tasks.json` without executing any process.
    pub fn load_workspace_manifests(
        &mut self,
        workspace_root: &std::path::Path,
    ) -> Result<usize, SurfaceError> {
        let mut loaded = 0usize;
        let srx_dir = workspace_root.join(".srx");
        if check_non_symlink_dir(&srx_dir)?
            && let Some(raw) = read_regular_task_manifest_capped(&srx_dir.join("tasks.toml"))?
        {
            let manifest = srx_kernel::TasksManifest::from_toml(&raw)
                .map_err(|e| SurfaceError::Platform(format!("invalid .srx/tasks.toml: {e}")))?;
            for spec in &manifest.tasks {
                self.register(UiTaskEntry::from_kernel_spec(spec, ".srx/tasks.toml"))?;
                loaded = loaded.saturating_add(1);
            }
        }
        let vscode_dir = workspace_root.join(".vscode");
        if check_non_symlink_dir(&vscode_dir)?
            && let Some(raw) = read_regular_task_manifest_capped(&vscode_dir.join("tasks.json"))?
        {
            let manifest = srx_kernel::import_vscode_tasks_jsonc(&raw)
                .map_err(|e| SurfaceError::Platform(format!("invalid .vscode/tasks.json: {e}")))?;
            for spec in &manifest.tasks {
                self.register(UiTaskEntry::from_kernel_spec(spec, ".vscode/tasks.json"))?;
                loaded = loaded.saturating_add(1);
            }
        }
        Ok(loaded)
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

    /// Evaluates trust rules for `label` and records a pending confirmation prompt when denied.
    pub fn request_run(&mut self, label: &str) -> Result<TaskRunRequestOutcome, SurfaceError> {
        let Some(task) = self.tasks.iter().find(|t| t.label == label).cloned() else {
            return Err(SurfaceError::Platform(format!("task not found: {label}")));
        };
        if !self.workspace_trusted {
            let prompt = TaskTrustPrompt {
                task_label: task.label.clone(),
                command_preview: task.command_preview(),
                reason: "Workspace is untrusted. Confirm trust before running tasks.".to_owned(),
            };
            self.pending_trust_prompt = Some(prompt.clone());
            return Ok(TaskRunRequestOutcome::PromptRequired(prompt));
        }
        if task.auto_run_denied {
            let prompt = TaskTrustPrompt {
                task_label: task.label.clone(),
                command_preview: task.command_preview(),
                reason: format!(
                    "Task '{}' requires explicit review before running (imported auto-run denied).",
                    task.label
                ),
            };
            self.pending_trust_prompt = Some(prompt.clone());
            return Ok(TaskRunRequestOutcome::PromptRequired(prompt));
        }
        self.pending_trust_prompt = None;
        Ok(TaskRunRequestOutcome::Authorized(task))
    }

    /// Confirms the pending trust prompt, marks workspace trusted, and approves that task.
    pub fn confirm_pending_prompt(&mut self) -> Result<UiTaskEntry, SurfaceError> {
        let Some(prompt) = self.pending_trust_prompt.take() else {
            return Err(SurfaceError::Platform(
                "no pending task trust prompt to confirm".to_owned(),
            ));
        };
        self.workspace_trusted = true;
        let Some(task) = self.tasks.iter_mut().find(|t| t.label == prompt.task_label) else {
            return Err(SurfaceError::Platform(format!(
                "task not found: {}",
                prompt.task_label
            )));
        };
        task.auto_run_denied = false;
        Ok(task.clone())
    }

    /// Dismisses any pending trust prompt without granting workspace trust.
    pub fn dismiss_pending_prompt(&mut self) {
        self.pending_trust_prompt = None;
    }

    /// Validates `task` and builds a `srxd` [`srx_proto::SessionSpawnReq`] with explicit `argv`.
    pub fn build_spawn_request(
        task: &UiTaskEntry,
        workspace_root: Option<&std::path::Path>,
        worktree_id: Option<String>,
        cols: u16,
        rows: u16,
    ) -> Result<srx_proto::SessionSpawnReq, SurfaceError> {
        let spec = srx_kernel::TaskSpec {
            label: task.label.clone(),
            command: task.command.clone(),
            args: task.args.clone(),
            cwd: task.cwd.clone(),
            env: BTreeMap::new(),
            group: srx_kernel::TaskGroup::None,
            depends_on: task.depends_on.clone(),
            problem_matchers: Vec::new(),
            presentation: srx_kernel::TaskPresentation::default(),
            is_background: false,
            auto_run_denied: task.auto_run_denied,
        };
        spec.validate()
            .map_err(|e| SurfaceError::Platform(format!("task '{}' rejected: {e}", task.label)))?;
        let resolved_cwd = match task.cwd.as_deref() {
            Some(raw) => {
                let clean = validate_task_cwd_field(raw)?;
                if std::path::Path::new(&clean).is_absolute() {
                    return Err(SurfaceError::Platform(format!(
                        "task '{}' cwd must be relative to workspace root",
                        task.label
                    )));
                }
                let root = workspace_root.ok_or_else(|| {
                    SurfaceError::Platform(format!(
                        "workspace root required to resolve task '{}' cwd",
                        task.label
                    ))
                })?;
                Some(root.join(clean).display().to_string())
            }
            None => workspace_root.map(|p| p.display().to_string()),
        };
        Ok(srx_proto::SessionSpawnReq {
            worktree_id,
            cwd: resolved_cwd,
            program: Some(task.command.clone()),
            args: task.args.clone(),
            cols: Some(cols),
            rows: Some(rows),
        })
    }

    /// Records a launched task PTY session, capped at [`MAX_UI_TASKS`].
    pub fn record_started_run(
        &mut self,
        task_label: &str,
        session_id: String,
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
    ) {
        if self.runs.len() >= MAX_UI_TASKS {
            self.runs.remove(0);
        }
        self.active_task_session_id = Some(session_id.clone());
        self.runs.push(UiTaskRun {
            task_label: task_label.to_owned(),
            session_id,
            program,
            args,
            cwd,
            alive: true,
            exit_code: None,
        });
    }

    /// Updates live status and exit code for a recorded task session.
    pub fn update_run_status(&mut self, session_id: &str, alive: bool, exit_code: Option<i32>) {
        for run in &mut self.runs {
            if run.session_id == session_id {
                run.alive = alive;
                run.exit_code = exit_code;
            }
        }
    }

    /// Returns the most recent recorded run for `label`, if any.
    pub fn latest_run(&self, label: &str) -> Option<&UiTaskRun> {
        self.runs.iter().rev().find(|r| r.task_label == label)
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
    MarketplaceSelectTap {
        tap: Option<String>,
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
                | Self::MarketplaceSelectTap { .. }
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
            | Self::MarketplaceSelectTap { .. }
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
            SubsystemAction::MarketplaceSelectTap { tap } => {
                self.marketplace.selected_tap = tap.as_deref().and_then(sanitize_tap_id);
                self.marketplace.selected_shard = None;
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
                if trusted
                    && let Some(ref prompt) = self.tasks.pending_trust_prompt
                    && self
                        .tasks
                        .tasks
                        .iter()
                        .find(|t| t.label == prompt.task_label)
                        .is_some_and(|t| !t.auto_run_denied)
                {
                    self.tasks.pending_trust_prompt = None;
                }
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
        assert_eq!(kiosk.subsystems().marketplace.active_tap(), "hub");
        assert!(
            kiosk
                .subsystems()
                .marketplace
                .build_search_request()
                .tap
                .is_none()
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

        assert!(
            kiosk
                .dispatch_subsystem_action(SubsystemAction::MarketplaceSelectTap {
                    tap: Some("shulni".to_owned()),
                })
                .is_ok()
        );
        assert_eq!(kiosk.subsystems().marketplace.active_tap(), "shulni");
        assert!(kiosk.subsystems().marketplace.selected_shard.is_none());
        assert_eq!(
            kiosk
                .subsystems()
                .marketplace
                .build_search_request()
                .tap
                .as_deref(),
            Some("shulni")
        );

        assert!(
            kiosk
                .dispatch_subsystem_action(SubsystemAction::MarketplaceSelectTap {
                    tap: Some("../shulni\u{202E}".to_owned()),
                })
                .is_ok()
        );
        assert_eq!(kiosk.subsystems().marketplace.active_tap(), "hub");
        assert!(
            kiosk
                .subsystems()
                .marketplace
                .build_search_request()
                .tap
                .is_none()
        );
        assert!(matches!(
            kiosk.dispatch_subsystem_action(SubsystemAction::TestToggleWatch),
            Err(SurfaceError::TvKioskReadOnly)
        ));
    }

    #[test]
    fn browser_state_and_webview_bridge_enforce_unified_policy_and_queue_drain() {
        let mut browser = super::SimpleBrowserState::default();
        assert!(
            browser
                .navigate_browser("https://main-abc123.localhost/index.html", &[])
                .is_ok()
        );
        assert!(
            browser
                .navigate_browser("https://sharbh.dev/ide/", &[])
                .is_ok()
        );
        assert!(
            browser
                .navigate_browser("https://vault.1password.com/", &[])
                .is_err()
        );
        assert!(browser.navigate_browser("file:///etc/hosts", &[]).is_err());
        assert_eq!(browser.history.len(), 2);

        let mut bridge = super::WebviewPanelBridge::default();
        bridge.send_json("browser", r#"{"op":"ping"}"#);
        let drained = bridge.drain_outbound();
        assert_eq!(drained.len(), 1);
        assert!(bridge.outbound_queue.is_empty());
        assert!(
            bridge
                .probe_daemon_health(std::path::Path::new("/nonexistent/srx-state-dir"))
                .is_err()
        );
    }

    #[test]
    fn hardens_marketplace_watch_plugins_tasks_and_subsystem_caps() {
        assert_eq!(
            super::sanitize_market_text("hi\u{200B}\u{202E}\u{E0041}!", 64),
            "hi!"
        );

        let mut market = super::MarketplacePanelState {
            query: "  plug\u{E0041}  ".to_owned(),
            selected_shard: Some(" s\u{200B}1 ".to_owned()),
            ..Default::default()
        };
        market.apply_search_response(&srx_proto::MarketSearchResp {
            tap: "hub".to_owned(),
            snapshot_version: 1,
            revocation_epoch: 1,
            source: "local".to_owned(),
            total_matched: 2,
            shards: Vec::new(),
            rows: vec![
                srx_proto::MarketCatalogRowDto {
                    coordinate: "hub/plug-blocked".to_owned(),
                    id: "plug-blocked".to_owned(),
                    class: "plugin".to_owned(),
                    version: "1.0.0".to_owned(),
                    summary: "blocked item".to_owned(),
                    license_spdx: "Apache-2.0".to_owned(),
                    trust_tier: " Blocked ".to_owned(),
                    status: "active".to_owned(),
                    byte_size: 10,
                    sha256: "abc".to_owned(),
                    install_command: Some("srx install plug-blocked".to_owned()),
                },
                srx_proto::MarketCatalogRowDto {
                    coordinate: "hub/plug-dead".to_owned(),
                    id: "plug-dead".to_owned(),
                    class: "plugin".to_owned(),
                    version: "1.0.0".to_owned(),
                    summary: "tombstoned".to_owned(),
                    license_spdx: "Apache-2.0".to_owned(),
                    trust_tier: "verified".to_owned(),
                    status: " TOMBSTONE ".to_owned(),
                    byte_size: 10,
                    sha256: "def".to_owned(),
                    install_command: Some("srx install plug-dead".to_owned()),
                },
            ],
        });
        assert!(market.rows()[0].install_command.is_none());
        assert!(market.rows()[1].install_command.is_none());
        assert_eq!(market.visible_rows().len(), 1);
        assert_eq!(market.visible_rows()[0].id, "plug-blocked");
        let req = market.build_search_request();
        assert_eq!(req.query, "plug");
        assert_eq!(req.shard_id.as_deref(), Some("s1"));

        let mut dbg = super::DebugPanelState::default();
        for bad in [
            "sec\u{200B}ret",
            "std::e\u{E0041}nv::vars()",
            "env!(\"HOME\")",
            "std::fs::read(\"x\")",
            concat!("Command", "::new(\"sh\")"),
            "my_credential",
            "private_key",
            "bearer_val",
        ] {
            assert!(
                dbg.add_watch(bad).is_err(),
                "expected watch denial for {bad:?}"
            );
        }
        assert!(dbg.add_watch("counter\u{200B}").is_ok());
        assert_eq!(dbg.watch_expressions, vec!["counter"]);

        let mut plugins = super::PluginsPanelState::default();
        let make_plugin =
            |id: &str, verified: bool, installed: bool, enabled: bool| super::PluginListEntry {
                plugin_id: id.to_owned(),
                display_name: id.to_owned(),
                version: "1.0.0".to_owned(),
                signature_verified: verified,
                installed,
                enabled,
                capabilities: Vec::new(),
                max_fuel: 1,
                max_memory_bytes: 1,
            };
        assert!(
            plugins
                .register(make_plugin(" \u{E0041} ", true, false, false))
                .is_err()
        );
        assert!(
            plugins
                .register(make_plugin("p0", false, true, true))
                .is_ok()
        );
        let p0 = plugins.visible_plugins()[0];
        assert!(!p0.installed && !p0.enabled);
        for i in 1..super::MAX_PLUGINS_LISTED {
            assert!(
                plugins
                    .register(make_plugin(&format!("p{i}"), true, false, false))
                    .is_ok()
            );
        }
        assert!(
            plugins
                .register(make_plugin("p0", true, true, true))
                .is_ok()
        );
        assert_eq!(plugins.visible_plugins().len(), super::MAX_PLUGINS_LISTED);
        assert!(
            plugins
                .register(make_plugin("overflow", true, false, false))
                .is_err()
        );

        let mut bridge = super::WebviewPanelBridge::default();
        for i in 0..(super::MAX_WEBVIEW_OUTBOUND_QUEUE + 10) {
            bridge.send_json("browser", format!("{{\"i\":{i}}}"));
        }
        assert_eq!(
            bridge.outbound_queue.len(),
            super::MAX_WEBVIEW_OUTBOUND_QUEUE
        );
        assert_eq!(bridge.outbound_queue[0].payload_json, "{\"i\":10}");

        let mut browser = super::SimpleBrowserState::default();
        for i in 0..(super::MAX_BROWSER_HISTORY + 5) {
            assert!(
                browser
                    .navigate_browser(&format!("https://main-abc.localhost/{i}"), &[])
                    .is_ok()
            );
        }
        assert_eq!(browser.history.len(), super::MAX_BROWSER_HISTORY);
        assert!(browser.history[0].ends_with("/5"));

        let mut out = super::OutputPanelState::default();
        for i in 0..(super::MAX_OUTPUT_CHANNELS + 5) {
            out.append(&format!("chan-{i:02}"), super::OutputLogLevel::Info, "ok");
        }
        assert_eq!(out.channels.len(), super::MAX_OUTPUT_CHANNELS);
        assert!(out.channels.contains_key("Sharbh"));

        let mut tasks = super::TasksPanelState::default();
        let make_task = |label: &str, deps: Vec<String>| super::UiTaskEntry {
            label: label.to_owned(),
            group: "build".to_owned(),
            depends_on: deps,
            source: "repo".to_owned(),
            auto_run_denied: false,
            command: "/bin/echo".to_owned(),
            args: vec!["ok".to_owned()],
            cwd: None,
        };
        for i in 0..super::MAX_UI_TASKS {
            assert!(
                tasks
                    .register(make_task(&format!("t{i}"), Vec::new()))
                    .is_ok()
            );
        }
        assert!(
            tasks
                .register(make_task(
                    "t0",
                    vec!["dep\u{E0041}\u{200B}1".to_owned(), String::new()]
                ))
                .is_ok()
        );
        assert_eq!(tasks.tasks[0].depends_on, vec!["dep1"]);
        assert!(tasks.register(make_task("overflow", Vec::new())).is_err());
    }

    #[test]
    fn tasks_panel_loads_manifests_gates_trust_and_rejects_shell_wrappers() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-tasks-panel-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        let srx_dir = dir.join(".srx");
        let vscode_dir = dir.join(".vscode");
        assert!(std::fs::create_dir_all(&srx_dir).is_ok());
        assert!(std::fs::create_dir_all(&vscode_dir).is_ok());
        assert!(
            std::fs::write(
                srx_dir.join("tasks.toml"),
                r#"
version = 1

[[tasks]]
label = "greet"
command = "/bin/echo"
args = ["hello"]
group = "build"
"#,
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                vscode_dir.join("tasks.json"),
                r#"{
  // Passive import test
  "version": "2.0.0",
  "tasks": [
    { "label": "vs-greet", "command": "/bin/echo", "args": ["from-vs"], "group": "test" }
  ]
}"#,
            )
            .is_ok()
        );

        let mut panel = super::TasksPanelState::default();
        let loaded = panel.load_workspace_manifests(&dir);
        assert_eq!(loaded.ok(), Some(2));
        assert!(!panel.workspace_trusted);
        let vs = panel.tasks.iter().find(|t| t.label == "vs-greet");
        assert!(vs.is_some_and(|t| t.auto_run_denied));

        // Untrusted workspace prompts instead of authorizing execution.
        let req = panel.request_run("greet");
        assert!(matches!(
            req,
            Ok(super::TaskRunRequestOutcome::PromptRequired(ref p)) if p.task_label == "greet"
        ));
        panel.dismiss_pending_prompt();
        assert!(panel.pending_trust_prompt.is_none());
        assert!(!panel.workspace_trusted);

        // Confirming prompt trusts workspace and authorizes the confirmed task.
        let _ = panel.request_run("greet");
        let confirmed = panel.confirm_pending_prompt();
        assert!(matches!(confirmed, Ok(ref t) if t.label == "greet"));
        assert!(panel.workspace_trusted);
        let spawn = confirmed.and_then(|t| {
            super::TasksPanelState::build_spawn_request(&t, Some(&dir), None, 80, 24)
        });
        assert!(matches!(
            spawn,
            Ok(ref s) if s.program.as_deref() == Some("/bin/echo") && s.args == vec!["hello"]
        ));

        // Imported VS Code task stays gated until explicitly confirmed.
        let vs_req = panel.request_run("vs-greet");
        assert!(matches!(
            vs_req,
            Ok(super::TaskRunRequestOutcome::PromptRequired(ref p)) if p.task_label == "vs-greet"
        ));
        let vs_confirmed = panel.confirm_pending_prompt();
        assert!(matches!(vs_confirmed, Ok(ref t) if t.label == "vs-greet" && !t.auto_run_denied));

        // Shell wrappers and traversal cwd are rejected fail-closed.
        let shell_task = super::UiTaskEntry {
            label: "bad-shell".to_owned(),
            group: "task".to_owned(),
            depends_on: Vec::new(),
            source: ".srx/tasks.toml".to_owned(),
            auto_run_denied: false,
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "echo nope".to_owned()],
            cwd: None,
        };
        assert!(
            super::TasksPanelState::build_spawn_request(&shell_task, Some(&dir), None, 80, 24)
                .is_err()
        );
        let traversal_task = super::UiTaskEntry {
            label: "bad-cwd".to_owned(),
            group: "task".to_owned(),
            depends_on: Vec::new(),
            source: ".srx/tasks.toml".to_owned(),
            auto_run_denied: false,
            command: "/bin/echo".to_owned(),
            args: vec!["nope".to_owned()],
            cwd: Some("../outside".to_owned()),
        };
        assert!(panel.register(traversal_task).is_err());

        // Symlinked task manifest is rejected.
        #[cfg(unix)]
        {
            let target = dir.join("real.toml");
            let sym_dir = dir.join("symws");
            let sym_srx = sym_dir.join(".srx");
            assert!(std::fs::write(&target, "version = 1\ntasks = []\n").is_ok());
            assert!(std::fs::create_dir_all(&sym_srx).is_ok());
            assert!(std::os::unix::fs::symlink(&target, sym_srx.join("tasks.toml")).is_ok());
            let mut sym_panel = super::TasksPanelState::default();
            assert!(sym_panel.load_workspace_manifests(&sym_dir).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_explorer_discovers_workspace_builds_argv_and_streams_cargo_output() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-test-explorer-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        let src_dir = dir.join("src");
        let target_dir = dir.join("target");
        assert!(std::fs::create_dir_all(&src_dir).is_ok());
        assert!(std::fs::create_dir_all(&target_dir).is_ok());
        assert!(
            std::fs::write(
                src_dir.join("lib.rs"),
                "#[test]\nfn test_alpha() {}\n#[test]\nfn test_beta() {}\n#[ignore]\n#[test]\nfn test_gamma() {}\n",
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                target_dir.join("ignored.rs"),
                "#[test]\nfn should_skip_target() {}\n",
            )
            .is_ok()
        );
        #[cfg(unix)]
        let ext_file = {
            let ext = std::env::temp_dir().join(format!("srx-test-explorer-ext-{nanos}.rs"));
            assert!(std::fs::write(&ext, "#[test]\nfn sym_test() {}\n").is_ok());
            assert!(std::os::unix::fs::symlink(&ext, src_dir.join("link.rs")).is_ok());
            ext
        };

        let mut panel = super::TestExplorerPanel::default();
        let count = panel.discover_workspace_rust_tests(&dir);
        assert_eq!(count.ok(), Some(3));
        assert!(panel.find_case("src/lib.rs::test_alpha").is_some());
        assert!(panel.find_case("src/link.rs::sym_test").is_none());
        assert!(
            panel
                .find_case("target/ignored.rs::should_skip_target")
                .is_none()
        );

        // Safe argv construction and injection rejection.
        let all_req =
            panel.build_cargo_test_spawn_request(&super::TestRunScope::All, &dir, None, 80, 24);
        assert!(matches!(
            all_req,
            Ok((ref r, _)) if r.program.as_deref() == Some("cargo") && r.args == vec!["test", "--color", "never"]
        ));
        let single_req = panel.build_cargo_test_spawn_request(
            &super::TestRunScope::Single("src/lib.rs::test_beta".to_owned()),
            &dir,
            None,
            80,
            24,
        );
        assert!(matches!(
            single_req,
            Ok((ref r, _)) if r.args == vec!["test", "--color", "never", "test_beta"]
        ));
        for bad in ["--help", "a;id", "$(whoami)", "foo bar"] {
            assert!(
                panel
                    .build_cargo_test_spawn_request(
                        &super::TestRunScope::Filter(bad.to_owned()),
                        &dir,
                        None,
                        80,
                        24,
                    )
                    .is_err()
            );
        }

        // Streamed libtest chunks across split lines with ANSI codes and failure peek.
        panel.begin_run(
            "sess-1".to_owned(),
            super::TestRunScope::All,
            "cargo test".to_owned(),
        );
        assert_eq!(
            panel.ingest_stream_chunk(
                "sess-1",
                "running 3 tests\n\x1b[32mtest tests::test_alpha ... ok\x1b[0m\ntest tests::test_be",
                true,
                None,
            ),
            1
        );
        assert_eq!(
            panel.ingest_stream_chunk(
                "sess-1",
                "ta ... FAILED\ntest tests::test_gamma ... ignored\n\nfailures:\n---- tests::test_beta stdout ----\nassertion `left == right` failed\n  left: 1\n right: 2\n",
                false,
                Some(101),
            ),
            2
        );
        assert_eq!(
            panel.find_case("src/lib.rs::test_alpha").map(|c| c.status),
            Some(super::TestCaseStatus::Passed)
        );
        assert_eq!(
            panel.find_case("src/lib.rs::test_beta").map(|c| c.status),
            Some(super::TestCaseStatus::Failed)
        );
        assert_eq!(
            panel.find_case("src/lib.rs::test_gamma").map(|c| c.status),
            Some(super::TestCaseStatus::Skipped)
        );
        assert_eq!(
            panel
                .active_peek
                .as_ref()
                .and_then(|p| p.expected.as_deref()),
            Some("1")
        );
        assert_eq!(
            panel.active_peek.as_ref().and_then(|p| p.actual.as_deref()),
            Some("2")
        );
        assert_eq!(
            panel.active_run.as_ref().map(|r| (
                r.passed_count,
                r.failed_count,
                r.ignored_count,
                r.alive,
                r.exit_code
            )),
            Some((1, 1, 1, false, Some(101)))
        );

        let failed_req = panel.build_cargo_test_spawn_request(
            &super::TestRunScope::FailedOnly,
            &dir,
            None,
            80,
            24,
        );
        assert!(matches!(
            failed_req,
            Ok((ref r, _)) if r.args == vec!["test", "--color", "never", "--", "test_beta"]
        ));

        let _ = std::fs::remove_dir_all(&dir);
        #[cfg(unix)]
        let _ = std::fs::remove_file(ext_file);
    }

    #[test]
    fn hardening_discover_workspace_rust_tests_skips_symlink_and_oversized_rs()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-ui-test-discover-hardening-{}-{nanos}",
            std::process::id()
        ));
        let src_dir = dir.join("src");
        std::fs::create_dir_all(&src_dir)?;

        let ok_file = src_dir.join("ok.rs");
        std::fs::write(&ok_file, "#[test]\nfn sample_ok() {}\n")?;

        let huge_file = src_dir.join("huge.rs");
        let file = std::fs::File::create(&huge_file)?;
        file.set_len(super::MAX_TEST_SOURCE_FILE_BYTES + 1)?;

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&ok_file, src_dir.join("link.rs"))?;
        }

        let mut panel = super::TestExplorerPanel::default();
        let count = panel
            .discover_workspace_rust_tests(&dir)
            .map_err(|e| format!("{e:?}"))?;
        let has_ok = panel.find_case("src/ok.rs::sample_ok").is_some();
        let has_huge = panel.find_case("src/huge.rs::sample_ok").is_some();
        let has_link = panel.find_case("src/link.rs::sample_ok").is_some();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(count, 1);
        assert!(has_ok);
        assert!(!has_huge);
        assert!(!has_link);
        Ok(())
    }

    #[test]
    fn hardening_task_manifest_rejects_symlink_and_oversized_file() -> Result<(), String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-ui-task-manifest-hardening-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

        let missing = dir.join("missing.toml");
        let missing_res =
            super::read_regular_task_manifest_capped(&missing).map_err(|e| format!("{e:?}"))?;
        assert_eq!(missing_res, None);

        let oversized = dir.join("tasks.toml");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&oversized)
            .map_err(|e| format!("create {}: {e}", oversized.display()))?;
        file.set_len(srx_kernel::MAX_TASKS_MANIFEST_BYTES as u64 + 1)
            .map_err(|e| format!("set_len {}: {e}", oversized.display()))?;
        drop(file);
        assert!(super::read_regular_task_manifest_capped(&oversized).is_err());

        #[cfg(unix)]
        {
            let target = dir.join("real.toml");
            let link = dir.join("link.toml");
            std::fs::write(&target, "version = 1\ntasks = []\n")
                .map_err(|e| format!("write {}: {e}", target.display()))?;
            std::os::unix::fs::symlink(&target, &link)
                .map_err(|e| format!("symlink {}: {e}", link.display()))?;
            assert!(super::read_regular_task_manifest_capped(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
