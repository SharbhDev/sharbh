//! `wasm32`-clean client runtime, direct `web-sys` WebGPU `GlyphGrid`, `Canvas2D` fallback,
//! and endpoint security policy (`FF-106`, `specs/surfaces.md`).
//!
//! Contains zero `std::time::{Instant, SystemTime}`, zero `wgpu`/`naga`/`vello`/`tree-sitter`,
//! zero `ServiceWorker`, and zero persistent browser storage tokens.

pub use crate::csp::{FORBIDDEN_WASM_RUNTIME_TOKENS, validate_bundle_hygiene, validate_relay_url};
use crate::error::WebError;
use srx_editor::{
    BufferFindMatch, BufferFindOptions, ByteOffset, CaseTransform, CharOffset, CompoundGotoQuery,
    CopyCutPayload, CursorSelection, EditorSession, FindError, FoldIndex, IndentationStyle,
    LineEnding, LinePermuteOp, MAX_MULTI_CURSOR_LIMIT, MAX_REPLACE_EXPANDED_COMPACT_BYTES,
    MAX_UNDO_BYTES, MultiCursorState, RopeBuffer, SnippetContext, TextBuffer, TextCodecOp,
    TextEdit, TextStats, build_convert_indentation_edits, build_ensure_final_newline_edit,
    build_regex_replace_edits, build_trim_trailing_whitespace_edits, comment_prefix_for_path,
    detect_indentation, expand_snippet, find_in_buffer, find_regex_in_buffer, permute_lines_edits,
};
use srx_kit::{
    BreakpointClass, DEFAULT_REFRESH_MHZ, DpadDir, EffectIntent, FidelityProfile, GpuAdapterKind,
    HostCapabilitySnapshot, MorphPolicyEngine, MorphSliderState, PowerSource, ProbeHealth,
    ProbeHealthMap, RemoteKind, SurfaceError, ThermalLevel, TierRange, TvFocusProfile,
    WebGpuFailoverState, WebRenderBackend,
};
use srx_proto::EgressTier;

/// Maximum editable buffer size inside the `wasm32` web editor island (`4 MiB`).
pub const WEB_MAX_EDITABLE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum TLS certificate validity for `WebTransport` server certificates (`14 d`).
pub const MAX_WEBTRANSPORT_CERT_DAYS: u16 = 14;
/// Hard cap for the gzipped single `srx-web` bundle (`2.0 MiB`).
pub const MAX_WEB_BUNDLE_GZIP_BYTES: usize = 2_097_152;
/// Warning target for the gzipped single `srx-web` bundle (`1.5 MiB`).
pub const TARGET_WEB_BUNDLE_GZIP_BYTES: usize = 1_572_864;
/// Maximum columns supported by [`GlyphGrid`].
pub const MAX_GLYPH_GRID_COLS: u16 = 320;
/// Maximum rows supported by [`GlyphGrid`].
pub const MAX_GLYPH_GRID_ROWS: u16 = 120;
/// Compact byte stride per packed WebGPU glyph instance (`col:u16, row:u16, cp:u32, fg:4, bg:4, flags:u32, res:u32`).
pub const GLYPH_INSTANCE_STRIDE_BYTES: usize = 24;

/// Bit flags packed into each 24-byte WebGPU glyph instance record.
pub const GLYPH_FLAG_BOLD: u32 = 1 << 0;
pub const GLYPH_FLAG_ITALIC: u32 = 1 << 1;
pub const GLYPH_FLAG_UNDERLINE: u32 = 1 << 2;

/// Transport kind accepted by [`validate_web_endpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebTransportKind {
    WebTransport,
    WebSocket,
}

/// Candidate `srxd` or `srx-relay` endpoint validated before opening a web client connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebEndpointTarget {
    pub transport: WebTransportKind,
    pub url: String,
    pub cert_validity_days: Option<u16>,
    pub authenticated_session: bool,
    pub register_service_worker: bool,
}

/// One cell in the bounded `GlyphGrid` backing WebGPU, `Canvas2D`, and DOM fallbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlyphCell {
    pub ch: char,
    pub fg_rgba: [u8; 4],
    pub bg_rgba: [u8; 4],
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
}

impl Default for GlyphCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg_rgba: [245, 245, 247, 255],
            bg_rgba: [17, 19, 25, 255],
            bold: false,
            italic: false,
            underline: false,
        }
    }
}

/// Deterministic `Canvas2D` fallback draw operation emitted when WebGPU fails over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Canvas2dDrawOp {
    FillRect {
        col: u16,
        row: u16,
        width_cols: u16,
        rgba: [u8; 4],
    },
    DrawGlyphRun {
        col: u16,
        row: u16,
        text: String,
        fg_rgba: [u8; 4],
    },
}

/// Bounded cell grid for direct `web-sys` WebGPU glyph instancing and `Canvas2D`/DOM fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlyphGrid {
    cols: u16,
    rows: u16,
    cells: Vec<GlyphCell>,
    dirty_rows: Vec<bool>,
    cursor_col: u16,
    cursor_row: u16,
}

impl GlyphGrid {
    /// Creates a bounded glyph grid clamped to `1..=320` columns by `1..=120` rows.
    pub fn new(cols: u16, rows: u16) -> Self {
        let clamped_cols = cols.clamp(1, MAX_GLYPH_GRID_COLS);
        let clamped_rows = rows.clamp(1, MAX_GLYPH_GRID_ROWS);
        let total = usize::from(clamped_cols) * usize::from(clamped_rows);
        Self {
            cols: clamped_cols,
            rows: clamped_rows,
            cells: vec![GlyphCell::default(); total],
            dirty_rows: vec![false; usize::from(clamped_rows)],
            cursor_col: 0,
            cursor_row: 0,
        }
    }

    /// Clears all cells to defaults, marks every row dirty, and resets the stream cursor.
    pub fn clear(&mut self) {
        self.cells.fill(GlyphCell::default());
        self.dirty_rows.fill(true);
        self.cursor_col = 0;
        self.cursor_row = 0;
    }

    fn scroll_up_one_row(&mut self) {
        let cols = usize::from(self.cols);
        let rows = usize::from(self.rows);
        if rows <= 1 {
            self.cells.fill(GlyphCell::default());
        } else {
            self.cells.copy_within(cols..cols * rows, 0);
            self.cells[cols * (rows - 1)..cols * rows].fill(GlyphCell::default());
        }
        self.dirty_rows.fill(true);
    }

    /// Appends UTF-8 terminal stream output at the tracked cursor with wrapping and scrolling.
    pub fn write_utf8_stream(&mut self, text: &str, fg_rgba: [u8; 4]) {
        let default_bg = GlyphCell::default().bg_rgba;
        for ch in text.chars() {
            match ch {
                '\r' => self.cursor_col = 0,
                '\n' => {
                    self.cursor_col = 0;
                    if self.cursor_row.saturating_add(1) < self.rows {
                        self.cursor_row = self.cursor_row.saturating_add(1);
                    } else {
                        self.scroll_up_one_row();
                    }
                }
                '\t' => {
                    let next_stop = (self.cursor_col / 4).saturating_add(1).saturating_mul(4);
                    if next_stop >= self.cols {
                        self.cursor_col = 0;
                        if self.cursor_row.saturating_add(1) < self.rows {
                            self.cursor_row = self.cursor_row.saturating_add(1);
                        } else {
                            self.scroll_up_one_row();
                        }
                    } else {
                        self.cursor_col = next_stop;
                    }
                }
                c if c.is_control() => {}
                c => {
                    let w = srx_kit::text::char_display_width(c) as u16;
                    if w == 0 {
                        continue;
                    }
                    if self.cursor_col.saturating_add(w) > self.cols {
                        self.cursor_col = 0;
                        if self.cursor_row.saturating_add(1) < self.rows {
                            self.cursor_row = self.cursor_row.saturating_add(1);
                        } else {
                            self.scroll_up_one_row();
                        }
                    }
                    let cell = GlyphCell {
                        ch: c,
                        fg_rgba,
                        bg_rgba: default_bg,
                        ..GlyphCell::default()
                    };
                    self.set_cell(self.cursor_col, self.cursor_row, cell);
                    if w == 2 && self.cursor_col.saturating_add(1) < self.cols {
                        self.set_cell(
                            self.cursor_col + 1,
                            self.cursor_row,
                            GlyphCell {
                                ch: ' ',
                                fg_rgba,
                                bg_rgba: default_bg,
                                ..GlyphCell::default()
                            },
                        );
                    }
                    self.cursor_col = self.cursor_col.saturating_add(w).min(self.cols);
                }
            }
        }
    }

    pub const fn cols(&self) -> u16 {
        self.cols
    }

    pub const fn rows(&self) -> u16 {
        self.rows
    }

    pub const fn cursor_col(&self) -> u16 {
        self.cursor_col
    }

    pub const fn cursor_row(&self) -> u16 {
        self.cursor_row
    }

    pub fn dirty_row_count(&self) -> usize {
        self.dirty_rows.iter().filter(|d| **d).count()
    }

    pub fn clear_dirty(&mut self) {
        self.dirty_rows.fill(false);
    }

    /// Writes one cell at `(col, row)`, returning `false` when out of bounds.
    pub fn set_cell(&mut self, col: u16, row: u16, cell: GlyphCell) -> bool {
        if col >= self.cols || row >= self.rows {
            return false;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        if let Some(slot) = self.cells.get_mut(idx) {
            *slot = cell;
            if let Some(flag) = self.dirty_rows.get_mut(usize::from(row)) {
                *flag = true;
            }
            return true;
        }
        false
    }

    /// Resizes the grid, preserving existing cells within the overlapping rectangle.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let new_cols = cols.clamp(1, MAX_GLYPH_GRID_COLS);
        let new_rows = rows.clamp(1, MAX_GLYPH_GRID_ROWS);
        if new_cols == self.cols && new_rows == self.rows {
            return;
        }
        let mut next = vec![GlyphCell::default(); usize::from(new_cols) * usize::from(new_rows)];
        let copy_rows = self.rows.min(new_rows);
        let copy_cols = self.cols.min(new_cols);
        for r in 0..copy_rows {
            let src_start = usize::from(r) * usize::from(self.cols);
            let dst_start = usize::from(r) * usize::from(new_cols);
            let len = usize::from(copy_cols);
            next[dst_start..dst_start + len]
                .clone_from_slice(&self.cells[src_start..src_start + len]);
            // When the new right edge cuts a wide glyph, remove the glyph.
            if copy_cols < self.cols
                && let Some(last) = next.get_mut(dst_start + len - 1)
                && srx_kit::text::char_display_width(last.ch) == 2
            {
                last.ch = ' ';
            }
        }
        self.cols = new_cols;
        self.rows = new_rows;
        self.cells = next;
        self.dirty_rows = vec![true; usize::from(new_rows)];
        self.cursor_col = self.cursor_col.min(new_cols.saturating_sub(1));
        self.cursor_row = self.cursor_row.min(new_rows.saturating_sub(1));
    }

    /// Writes UTF-8 text horizontally from `(col, row)`, stepping by Unicode display width.
    pub fn write_str_at(&mut self, col: u16, row: u16, text: &str, fg_rgba: [u8; 4]) -> u16 {
        if row >= self.rows || col >= self.cols {
            return 0;
        }
        let mut cur_col = col;
        let mut written = 0u16;
        for ch in text.chars() {
            let w = srx_kit::text::char_display_width(ch) as u16;
            if w == 0 {
                continue;
            }
            // The first cell can be the second cell of an old wide glyph. Remove that glyph,
            // because it paints over the new cell. The next `set_cell` marks the row dirty.
            if cur_col == col
                && col > 0
                && let Some(lead) = self
                    .cells
                    .get_mut(usize::from(row) * usize::from(self.cols) + usize::from(col - 1))
                && srx_kit::text::char_display_width(lead.ch) == 2
            {
                lead.ch = ' ';
            }
            if cur_col.saturating_add(w) > self.cols {
                // A wide glyph does not fit in the last column. Clear that column, so no old
                // glyph stays next to the new text.
                self.set_cell(
                    cur_col,
                    row,
                    GlyphCell {
                        fg_rgba,
                        ..GlyphCell::default()
                    },
                );
                break;
            }
            let bg = GlyphCell::default().bg_rgba;
            let cell = GlyphCell {
                ch,
                fg_rgba,
                bg_rgba: bg,
                ..GlyphCell::default()
            };
            if self.set_cell(cur_col, row, cell) {
                written = written.saturating_add(w);
            }
            if w == 2 && cur_col + 1 < self.cols {
                self.set_cell(
                    cur_col + 1,
                    row,
                    GlyphCell {
                        ch: ' ',
                        fg_rgba,
                        bg_rgba: bg,
                        ..GlyphCell::default()
                    },
                );
            }
            cur_col = cur_col.saturating_add(w);
        }
        written
    }

    /// Packs dirty rows (or all rows if none are marked dirty) into 24-byte WebGPU instance records.
    pub fn pack_webgpu_glyph_instances(&self) -> Vec<u8> {
        let include_all = self.dirty_row_count() == 0;
        let default_bg = GlyphCell::default().bg_rgba;
        let mut out = Vec::new();
        for row in 0..self.rows {
            if !include_all
                && !self
                    .dirty_rows
                    .get(usize::from(row))
                    .copied()
                    .unwrap_or(false)
            {
                continue;
            }
            for col in 0..self.cols {
                let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
                let Some(cell) = self.cells.get(idx) else {
                    continue;
                };
                if cell.ch == ' ' && cell.bg_rgba == default_bg && !cell.underline {
                    continue;
                }
                let mut flags = 0u32;
                if cell.bold {
                    flags |= GLYPH_FLAG_BOLD;
                }
                if cell.italic {
                    flags |= GLYPH_FLAG_ITALIC;
                }
                if cell.underline {
                    flags |= GLYPH_FLAG_UNDERLINE;
                }
                out.extend_from_slice(&col.to_le_bytes());
                out.extend_from_slice(&row.to_le_bytes());
                out.extend_from_slice(&(cell.ch as u32).to_le_bytes());
                out.extend_from_slice(&cell.fg_rgba);
                out.extend_from_slice(&cell.bg_rgba);
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        out
    }

    /// Builds deterministic `Canvas2D` fallback draw operations for the active grid.
    pub fn build_canvas2d_commands(&self) -> Vec<Canvas2dDrawOp> {
        let default_bg = GlyphCell::default().bg_rgba;
        let mut ops = Vec::new();
        for row in 0..self.rows {
            let start = usize::from(row) * usize::from(self.cols);
            let mut col = 0u16;
            while col < self.cols {
                let Some(cell) = self.cells.get(start + usize::from(col)) else {
                    break;
                };
                let styled_space = cell.ch == ' ' && (cell.bg_rgba != default_bg || cell.underline);
                if cell.ch == ' ' && !styled_space {
                    col = col.saturating_add(1);
                    continue;
                }
                let run_col = col;
                let fg = cell.fg_rgba;
                let bg = cell.bg_rgba;
                let mut text = String::new();
                while col < self.cols {
                    let Some(next) = self.cells.get(start + usize::from(col)) else {
                        break;
                    };
                    let next_styled =
                        next.ch == ' ' && (next.bg_rgba != default_bg || next.underline);
                    if (next.ch == ' ' && !next_styled) || next.fg_rgba != fg || next.bg_rgba != bg
                    {
                        break;
                    }
                    text.push(next.ch);
                    col = col.saturating_add(1);
                }
                let width_cols = col.saturating_sub(run_col);
                ops.push(Canvas2dDrawOp::FillRect {
                    col: run_col,
                    row,
                    width_cols,
                    rgba: bg,
                });
                if text.chars().any(|c| c != ' ') || cell.underline {
                    ops.push(Canvas2dDrawOp::DrawGlyphRun {
                        col: run_col,
                        row,
                        text,
                        fg_rgba: fg,
                    });
                }
            }
        }
        ops
    }

    /// Emits trimmed semantic text lines for screen-reader and DOM fallback rendering.
    pub fn render_dom_accessibility_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for row in 0..self.rows {
            let start = usize::from(row) * usize::from(self.cols);
            let end = start + usize::from(self.cols);
            let Some(slice) = self.cells.get(start..end) else {
                continue;
            };
            let line: String = slice.iter().map(|c| c.ch).collect();
            let trimmed = line.trim_end();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_owned());
            }
        }
        lines
    }
}

fn extract_authority(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("wss://"))
        .or_else(|| url.strip_prefix("ws://"))?;
    let host_part = rest.split(['/', '?', '#']).next()?;
    if host_part.is_empty() || host_part.contains('@') {
        return None;
    }
    Some(host_part)
}

fn parse_loopback_authority(authority: &str) -> bool {
    let is_valid_port = |port_str: &str| {
        (1..=5).contains(&port_str.len())
            && !port_str.starts_with('0')
            && port_str.bytes().all(|b| b.is_ascii_digit())
            && port_str.parse::<u16>().is_ok_and(|p| p >= 1)
    };
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inner, trailing)) = after_open.split_once(']') else {
            return false;
        };
        if inner != "::1" {
            return false;
        }
        return if trailing.is_empty() {
            true
        } else {
            trailing.strip_prefix(':').is_some_and(is_valid_port)
        };
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if !(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1") {
        return false;
    }
    port_opt.is_none_or(is_valid_port)
}

fn has_unsafe_endpoint_path(path_and_query: &str) -> bool {
    let path = path_and_query.split(['?', '#']).next().unwrap_or("");
    if path.split('/').any(|seg| seg == "..") {
        return true;
    }
    let lower = path_and_query.to_ascii_lowercase();
    if ["%00", "%0a", "%0d", "%2f", "%5c"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return true;
    }
    let path_lower = path.to_ascii_lowercase();
    path_lower
        .split('/')
        .any(|seg| seg.replace("%2e", ".") == "..")
}

/// Validates a `srxd` or `srx-relay` client target against `ServiceWorker` bans,
/// authentication requirements, `14 d` `WebTransport` cert caps, and `AirgapLocal`.
pub fn validate_web_endpoint(
    target: &WebEndpointTarget,
    egress: EgressTier,
    allowed_relays: &[String],
) -> Result<(), WebError> {
    if target.register_service_worker {
        return Err(WebError::Forbidden(
            "ServiceWorker registration is forbidden in srx-web.".to_owned(),
        ));
    }
    if !target.authenticated_session {
        return Err(WebError::Unauthorized(
            "Endpoint connection requires an authenticated session.".to_owned(),
        ));
    }
    let url = target.url.trim();
    if url.is_empty()
        || !url.is_ascii()
        || url.bytes().any(|b| {
            b <= 0x20
                || b == 0x7F
                || matches!(b, b'*' | b';' | b'\'' | b'"' | b',' | b'\\' | b'<' | b'>')
        })
    {
        return Err(WebError::RelayConnectBlocked(
            "Endpoint URL is empty or contains forbidden characters.".to_owned(),
        ));
    }
    let Some(authority) = extract_authority(url) else {
        return Err(WebError::RelayConnectBlocked(format!(
            "Endpoint URL '{url}' has an unsupported scheme or authority."
        )));
    };
    let loopback = parse_loopback_authority(authority);

    match target.transport {
        WebTransportKind::WebTransport => {
            if !url.starts_with("https://") {
                return Err(WebError::RelayConnectBlocked(
                    "WebTransport endpoint must use https:// scheme.".to_owned(),
                ));
            }
            match target.cert_validity_days {
                Some(days) if (1..=MAX_WEBTRANSPORT_CERT_DAYS).contains(&days) => {}
                Some(days) => {
                    return Err(WebError::Forbidden(format!(
                        "WebTransport certificate validity {days}d exceeds {MAX_WEBTRANSPORT_CERT_DAYS}d cap."
                    )));
                }
                None => {
                    return Err(WebError::Forbidden(
                        "WebTransport endpoint requires explicit certificate validity metadata."
                            .to_owned(),
                    ));
                }
            }
        }
        WebTransportKind::WebSocket => {
            if url.starts_with("ws://") && !loopback {
                return Err(WebError::RelayConnectBlocked(
                    "Insecure ws:// WebSocket is permitted on loopback only.".to_owned(),
                ));
            }
            if !url.starts_with("wss://") && !url.starts_with("ws://") {
                return Err(WebError::RelayConnectBlocked(
                    "WebSocket endpoint must use wss:// or loopback ws://.".to_owned(),
                ));
            }
        }
    }

    let rest_after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("wss://"))
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or("");
    let path_and_query = rest_after_scheme.get(authority.len()..).unwrap_or("");
    if has_unsafe_endpoint_path(path_and_query) {
        return Err(WebError::RelayConnectBlocked(format!(
            "Endpoint '{url}' contains forbidden traversal or encoded control sequences."
        )));
    }

    if !loopback {
        let normalized = validate_relay_url(url, egress)?;
        let allowed = allowed_relays.iter().any(|candidate| {
            let trimmed = candidate.trim().trim_end_matches('/');
            normalized == trimmed || normalized.starts_with(&format!("{trimmed}/"))
        });
        if !allowed {
            return Err(WebError::RelayConnectBlocked(format!(
                "Endpoint '{normalized}' is not in the pinned relay allowlist."
            )));
        }
    }

    Ok(())
}

/// Maximum query byte cap for [`WebEditorIsland`] live find/replace state.
pub const MAX_WEB_FIND_QUERY_BYTES: usize = 512;

/// Snapshot of the live Sublime-style status bar derived from [`WebEditorIsland`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebEditorStatus {
    pub line: usize,
    pub col: usize,
    pub cursors: usize,
    pub bookmarks: usize,
    pub indent_label: String,
    pub eol_label: &'static str,
    pub line_count: usize,
    pub large_file_mode: bool,
    pub dirty: bool,
    pub find_matches: usize,
    pub find_active_index: Option<usize>,
}

/// Headless `wasm32`-clean editor island mounted on `/editor` with zero browser storage (`FF-185`).
#[derive(Debug, Clone)]
pub struct WebEditorIsland {
    pub rel_path: String,
    pub session: EditorSession,
    pub dirty: bool,
    pub distraction_free: bool,
    pub indentation: IndentationStyle,
    pub word_wrap: bool,
    pub rulers: Vec<u16>,
    pub clipboard: Option<CopyCutPayload>,
    pub folds: FoldIndex,
    pub find_query: String,
    pub replace_text: String,
    pub find_open: bool,
    pub find_case_sensitive: bool,
    pub find_whole_word: bool,
    pub find_match_index: usize,
    pub goto_query: String,
    edit_ts_seq: u64,
}

impl WebEditorIsland {
    /// Opens UTF-8 `text` inside the ephemeral in-memory web editor island.
    pub fn open_text(rel_path: impl Into<String>, text: &str) -> Self {
        let buffer = RopeBuffer::from_str(text);
        let indentation = detect_indentation(&buffer, 4);
        let mut folds = FoldIndex::new();
        folds.recompute(&buffer);
        let session = EditorSession::new(
            buffer,
            WEB_MAX_EDITABLE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            18,
        );
        Self {
            rel_path: rel_path.into(),
            session,
            dirty: false,
            distraction_free: false,
            indentation,
            word_wrap: false,
            rulers: vec![80],
            clipboard: None,
            folds,
            find_query: String::new(),
            replace_text: String::new(),
            find_open: false,
            find_case_sensitive: false,
            find_whole_word: false,
            find_match_index: 0,
            goto_query: String::new(),
            edit_ts_seq: 1,
        }
    }

    /// Returns the active buffer UTF-8 content.
    pub fn text(&self) -> String {
        self.session
            .buffer
            .slice_utf8(ByteOffset(0)..self.session.buffer.len_bytes())
            .unwrap_or_default()
    }

    /// Returns `true` when the active buffer exceeds editable/full-analysis thresholds.
    pub fn is_large_file_mode(&self) -> bool {
        self.session.is_large_file_fallback()
    }

    /// Inserts `text` across all active cursors through `EditorSession`.
    pub fn insert_text(&mut self, text: &str) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_insert_edits(&self.session.buffer, text, text.chars().count())
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("insert", edits, after, true)
    }

    fn apply_cursor_edits(
        &mut self,
        label: &str,
        edits: Vec<TextEdit>,
        after: MultiCursorState,
        coalesce: bool,
    ) -> Result<(), WebError> {
        if edits.is_empty() {
            return Ok(());
        }
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits(label, edits, after, ts, coalesce)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.dirty = !self.session.undo.is_at_saved_checkpoint();
        Ok(())
    }

    /// Selects the entire buffer.
    pub fn select_all(&mut self) {
        self.session.cursors = MultiCursorState::select_all(&self.session.buffer);
    }

    /// Collapses multiple selections down to the primary cursor.
    pub fn collapse_cursors(&mut self) -> bool {
        self.session.cursors.collapse_to_primary()
    }

    /// Adds the next wrapped match for the primary selection (or selects word under caret).
    pub fn add_next_match(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .add_next_match(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Skips the last-added occurrence and moves to the next wrapped match.
    pub fn skip_next_match(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .skip_next_match(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Selects all occurrences of the primary selection (or word under caret).
    pub fn select_all_matches(&mut self) -> Result<usize, WebError> {
        self.session
            .cursors
            .select_all_matches(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Splits multi-line selections into one caret/selection per line.
    pub fn split_selection_into_lines(&mut self) -> Result<usize, WebError> {
        self.session
            .cursors
            .split_selection_into_lines(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        Ok(self.session.cursors.selections.len())
    }

    /// Expands every selection to full line(s).
    pub fn expand_selection_to_line(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .expand_selection_to_line(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Adds a vertical cursor directly above (`up == true`) or below the extreme cursor.
    pub fn add_cursor_vertical(&mut self, up: bool) -> Result<bool, WebError> {
        self.session
            .cursors
            .add_cursor_vertical(&self.session.buffer, up, MAX_MULTI_CURSOR_LIMIT)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Deletes backward across all active cursors.
    pub fn backspace(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_backspace_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("backspace", edits, after, false)
    }

    /// Deletes forward across all active cursors.
    pub fn delete_forward(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_delete_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("delete", edits, after, false)
    }

    /// Toggles line comments across all touched lines using the file's prefix.
    pub fn toggle_line_comment(&mut self) -> Result<(), WebError> {
        let prefix = comment_prefix_for_path(&self.rel_path);
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_comment_edits(&self.session.buffer, prefix)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("toggle_comment", edits, after, false)
    }

    /// Duplicates each cursor's line or selected span.
    pub fn duplicate_line_or_selection(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_duplicate_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("duplicate_line", edits, after, false)
    }

    /// Deletes all touched lines across all active cursors.
    pub fn delete_line(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_delete_line_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("delete_line", edits, after, false)
    }

    /// Swaps touched lines up or down.
    pub fn swap_lines(&mut self, move_up: bool) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_swap_lines_edits(&self.session.buffer, move_up)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("swap_lines", edits, after, false)
    }

    /// Inserts an indented blank line before or after each touched line.
    pub fn insert_line(&mut self, before: bool) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_insert_line_edits(&self.session.buffer, before)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("insert_line", edits, after, false)
    }

    /// Indents or outdents touched lines using the active indentation unit.
    pub fn indent_lines(&mut self, indent: bool) -> Result<(), WebError> {
        let unit = self.indentation.indent_unit();
        let (edits, after) = self
            .session
            .cursors
            .build_indent_edits(&self.session.buffer, indent, &unit)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("indent_lines", edits, after, false)
    }

    /// Joins each selection's lines (or current and next line) with one space.
    pub fn join_lines(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_join_lines_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("join_lines", edits, after, false)
    }

    /// Transforms case across all active selections (or words under empty carets).
    pub fn transform_case(&mut self, kind: CaseTransform) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_case_transform_edits(&self.session.buffer, kind)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("transform_case", edits, after, false)
    }

    /// Transposes characters around carets or cycles selected texts.
    pub fn transpose(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_transpose_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("transpose", edits, after, false)
    }

    /// Sorts, reverses, or deduplicates the buffer lines.
    pub fn sort_lines(&mut self, op: LinePermuteOp) -> Result<(), WebError> {
        let range = ByteOffset(0)..self.session.buffer.len_bytes();
        let edits = permute_lines_edits(&self.session.buffer, range, op)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let after = map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
        self.apply_cursor_edits("sort_lines", edits, after, false)
    }

    /// Copies selected text (or whole line when carets are empty) into the island clipboard.
    pub fn copy_selection(&mut self) -> Result<String, WebError> {
        let payload = self
            .session
            .cursors
            .build_copy_payload(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let text = payload.text.clone();
        self.clipboard = Some(payload);
        Ok(text)
    }

    /// Cuts selected text (or whole line when carets are empty) into the island clipboard.
    pub fn cut_selection(&mut self) -> Result<String, WebError> {
        let (payload, edits, after) = self
            .session
            .cursors
            .build_cut_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let text = payload.text.clone();
        self.clipboard = Some(payload);
        self.apply_cursor_edits("cut", edits, after, false)?;
        Ok(text)
    }

    /// Pastes `text` across all active cursors using whole-line semantics when matching clipboard.
    pub fn paste_text(&mut self, text: &str) -> Result<(), WebError> {
        let payload = match self.clipboard.as_ref() {
            Some(cur) if cur.text == text => cur.clone(),
            _ => CopyCutPayload {
                text: text.to_owned(),
                whole_line: false,
            },
        };
        let (edits, after) = self
            .session
            .cursors
            .build_paste_payload_edits(&self.session.buffer, &payload)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("paste", edits, after, false)
    }

    /// Converts leading indentation between spaces and hard tabs.
    pub fn convert_indentation(&mut self, to_spaces: bool) -> Result<usize, WebError> {
        let edits = build_convert_indentation_edits(
            &self.session.buffer,
            to_spaces,
            self.indentation.tab_size,
        )
        .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let count = edits.len();
        self.indentation.use_spaces = to_spaces;
        if count > 0 {
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_cursor_edits("convert_indentation", edits, after, false)?;
        }
        Ok(count)
    }

    /// Detects indentation style from the current buffer content.
    pub fn detect_indentation(&mut self) -> IndentationStyle {
        let detected = detect_indentation(&self.session.buffer, self.indentation.tab_size);
        self.indentation = detected;
        detected
    }

    /// Updates buffer line-ending mode (`LF` or `CRLF`).
    pub fn set_line_ending(&mut self, line_ending: LineEnding) -> Result<bool, WebError> {
        let changed = self
            .session
            .buffer
            .set_line_ending(line_ending)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if changed {
            self.dirty = true;
        }
        Ok(changed)
    }

    /// Trims trailing ASCII spaces and tabs from every line.
    pub fn trim_trailing_whitespace(&mut self) -> Result<usize, WebError> {
        let edits = build_trim_trailing_whitespace_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let count = edits.len();
        if count > 0 {
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_cursor_edits("trim_trailing_whitespace", edits, after, false)?;
        }
        Ok(count)
    }

    /// Appends a matching final line ending when the buffer is non-empty and lacks one.
    pub fn ensure_final_newline(&mut self) -> Result<bool, WebError> {
        let Some(edit) = build_ensure_final_newline_edit(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?
        else {
            return Ok(false);
        };
        let edits = vec![edit];
        let after = map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
        self.apply_cursor_edits("ensure_final_newline", edits, after, false)?;
        Ok(true)
    }

    /// Toggles soft word wrap inside the web editor island.
    pub fn toggle_word_wrap(&mut self) -> bool {
        self.word_wrap = !self.word_wrap;
        self.word_wrap
    }

    /// Deletes from each cursor to the start (`to_end == false`) or end of its line.
    pub fn delete_to_line_boundary(&mut self, to_end: bool) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_delete_to_line_boundary_edits(&self.session.buffer, to_end)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("delete_to_line_boundary", edits, after, false)
    }

    /// Deletes an empty auto-closed pair around carets, or falls back to standard backspace.
    pub fn smart_backspace(&mut self) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_smart_backspace_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if !edits.is_empty() {
            return self.apply_cursor_edits("smart_backspace", edits, after, false);
        }
        self.backspace()
    }

    /// Recomputes and collapses every fold range in the island buffer.
    pub fn fold_all(&mut self) {
        self.folds.recompute(&self.session.buffer);
        self.folds.fold_all();
    }

    /// Recomputes and expands every fold range in the island buffer.
    pub fn unfold_all(&mut self) {
        self.folds.recompute(&self.session.buffer);
        self.folds.unfold_all();
    }

    /// Recomputes folds and collapses ranges at nesting depth `>= level` (1-based).
    pub fn fold_level(&mut self, level: usize) -> usize {
        self.folds.recompute(&self.session.buffer);
        self.folds.fold_level(level.clamp(1, 9))
    }

    /// Moves every cursor by one subword boundary (`camelCase`, `HTTPServer`, `snake_case`).
    pub fn move_subword(&mut self, forward: bool, extend: bool) -> Result<bool, WebError> {
        self.session
            .cursors
            .move_subword(&self.session.buffer, forward, extend)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Toggles block comments across all active selections using file-specific delimiters.
    pub fn toggle_block_comment(&mut self) -> Result<bool, WebError> {
        let (open, close) = srx_editor::block_comment_delimiters_for_path(&self.rel_path);
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_block_comment_edits(&self.session.buffer, open, close)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.toggle_block_comment", edits, after, false)?;
        Ok(true)
    }

    /// Expands every selection to contiguous lines with equal or deeper indentation.
    pub fn expand_selection_to_indentation(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .expand_selection_to_indentation(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Expands every selection to the innermost enclosing matching quote pair.
    pub fn expand_selection_to_quotes(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .expand_selection_to_quotes(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Deletes one word (or subword) left or right at each caret, or deletes non-empty selections.
    pub fn delete_word(&mut self, forward: bool, subword: bool) -> Result<bool, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_delete_word_edits(&self.session.buffer, forward, subword)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.delete_word", edits, after, false)?;
        Ok(true)
    }

    /// Extracts the primary selection text, or the word under the primary caret.
    pub fn extract_find_target(&self) -> Result<Option<String>, WebError> {
        self.session
            .cursors
            .extract_find_target(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Opens the live find bar, auto-seeding from a single-line selection or word under caret.
    pub fn open_find(&mut self) {
        self.find_open = true;
        if let Ok(Some(seed)) = self.extract_find_target()
            && !seed.is_empty()
            && !seed.contains('\n')
            && seed.len() <= MAX_WEB_FIND_QUERY_BYTES
        {
            self.find_query = seed;
            self.find_match_index = 0;
        }
    }

    /// Closes the live find bar and resets match indexing.
    pub fn close_find(&mut self) {
        self.find_open = false;
        self.find_query.clear();
        self.find_match_index = 0;
    }

    /// Updates `find_query` (capped at `512` bytes) and returns total match count.
    pub fn set_find_query(&mut self, query: impl Into<String>) -> usize {
        let mut q = query.into();
        if q.len() > MAX_WEB_FIND_QUERY_BYTES {
            let mut end = MAX_WEB_FIND_QUERY_BYTES;
            while end > 0 && !q.is_char_boundary(end) {
                end -= 1;
            }
            q.truncate(end);
        }
        self.find_query = q;
        self.find_open = !self.find_query.is_empty();
        self.find_match_index = 0;
        let matches = self.find_matches();
        if let Some(first) = matches.first() {
            self.select_find_match_range(first);
        }
        matches.len()
    }

    /// Returns active literal find matches respecting case and whole-word flags.
    pub fn find_matches(&self) -> Vec<BufferFindMatch> {
        if self.find_query.is_empty() || self.is_large_file_mode() {
            return Vec::new();
        }
        find_in_buffer(
            &self.session.buffer,
            &BufferFindOptions {
                query: self.find_query.clone(),
                case_sensitive: self.find_case_sensitive,
                whole_word: self.find_whole_word,
                selection_only: None,
                max_matches: 1_024,
            },
        )
    }

    fn select_find_match_range(&mut self, hit: &BufferFindMatch) {
        let start = self
            .session
            .buffer
            .byte_to_char(hit.range.start)
            .unwrap_or(CharOffset(0));
        let end = self
            .session
            .buffer
            .byte_to_char(hit.range.end)
            .unwrap_or(start);
        self.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: start,
            head: end,
            preferred_col: None,
        });
    }

    /// Cycles to the next find match with wrap-around and selects it.
    pub fn find_next(&mut self) -> Option<(usize, usize)> {
        let matches = self.find_matches();
        let total = matches.len();
        if total == 0 {
            self.find_match_index = 0;
            return None;
        }
        self.find_match_index = (self.find_match_index + 1) % total;
        if let Some(hit) = matches.get(self.find_match_index) {
            self.select_find_match_range(hit);
        }
        Some((self.find_match_index + 1, total))
    }

    /// Cycles to the previous find match with wrap-around and selects it.
    pub fn find_prev(&mut self) -> Option<(usize, usize)> {
        let matches = self.find_matches();
        let total = matches.len();
        if total == 0 {
            self.find_match_index = 0;
            return None;
        }
        self.find_match_index = if self.find_match_index == 0 {
            total - 1
        } else {
            self.find_match_index - 1
        };
        if let Some(hit) = matches.get(self.find_match_index) {
            self.select_find_match_range(hit);
        }
        Some((self.find_match_index + 1, total))
    }

    /// Converts all active find matches into multi-cursor selections (`Alt+Enter` Find All).
    pub fn select_all_find_matches(&mut self) -> Result<usize, WebError> {
        let matches = self.find_matches();
        if matches.is_empty() {
            return Ok(0);
        }
        let mut sels = Vec::with_capacity(matches.len().min(MAX_MULTI_CURSOR_LIMIT));
        for hit in matches.into_iter().take(MAX_MULTI_CURSOR_LIMIT) {
            let start = self
                .session
                .buffer
                .byte_to_char(hit.range.start)
                .unwrap_or(CharOffset(0));
            let end = self
                .session
                .buffer
                .byte_to_char(hit.range.end)
                .unwrap_or(start);
            sels.push(CursorSelection {
                anchor: start,
                head: end,
                preferred_col: None,
            });
        }
        let mut state = MultiCursorState {
            selections: sels,
            primary: 0,
        };
        state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let count = state.selections.len();
        self.session.cursors = state;
        self.find_open = false;
        self.find_match_index = 0;
        Ok(count)
    }

    /// Jumps the primary cursor to `line_one_based` (clamped to `[1, line_count]`).
    pub fn goto_line(&mut self, line_one_based: usize) -> usize {
        let line_count = self.session.buffer.len_lines().max(1);
        let target_1 = line_one_based.max(1).min(line_count as usize);
        let target_0 = (target_1 - 1) as u64;
        let start_char = self
            .session
            .buffer
            .line_byte_range(target_0)
            .and_then(|r| self.session.buffer.byte_to_char(r.start).ok())
            .unwrap_or(CharOffset(0));
        self.session.cursors = MultiCursorState::new(CursorSelection::caret(start_char));
        target_1
    }

    /// Returns a live snapshot of the Sublime-style editor status bar.
    pub fn status_bar(&self) -> WebEditorStatus {
        let (line, col) = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .or_else(|| self.session.cursors.selections.first())
            .and_then(|s| self.session.buffer.char_to_byte(s.head).ok())
            .and_then(|b| self.session.buffer.byte_to_line_byte_col(b).ok())
            .map_or((1usize, 1usize), |(ln, col_b)| {
                (ln as usize + 1, col_b.0 as usize + 1)
            });
        let indent = self.indentation.normalized();
        let indent_label = if indent.use_spaces {
            format!("Spaces:{}", indent.tab_size)
        } else {
            format!("Tabs:{}", indent.tab_size)
        };
        let eol_label = match self.session.buffer.encoding().line_ending {
            LineEnding::Lf => "LF",
            LineEnding::Crlf => "CRLF",
        };
        let find_count = self.find_matches().len();
        let find_active_index = if find_count > 0 {
            Some(self.find_match_index.min(find_count - 1) + 1)
        } else {
            None
        };
        WebEditorStatus {
            line,
            col,
            cursors: self.session.cursors.selections.len(),
            bookmarks: self.session.bookmarks.list().len(),
            indent_label,
            eol_label,
            line_count: self.session.buffer.len_lines().max(1) as usize,
            large_file_mode: self.is_large_file_mode(),
            dirty: self.dirty,
            find_matches: find_count,
            find_active_index,
        }
    }

    /// Turns every bookmark anchor into a multi-cursor caret (capped at `MAX_MULTI_CURSOR_LIMIT`).
    pub fn select_all_bookmarks(&mut self) -> usize {
        let anchors = self.session.bookmarks.list();
        if anchors.is_empty() {
            return 0;
        }
        let max_bytes = self.session.buffer.len_bytes().0;
        let mut sels = Vec::with_capacity(anchors.len().min(MAX_MULTI_CURSOR_LIMIT));
        for anchor in anchors.into_iter().take(MAX_MULTI_CURSOR_LIMIT) {
            let clamped = ByteOffset(anchor.offset.0.min(max_bytes));
            if let Ok(ch) = self.session.buffer.byte_to_char(clamped) {
                sels.push(CursorSelection::caret(ch));
            }
        }
        if sels.is_empty() {
            return 0;
        }
        let mut state = MultiCursorState {
            selections: sels,
            primary: 0,
        };
        state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let count = state.selections.len();
        self.session.cursors = state;
        count
    }

    /// Clears all bookmark anchors and returns how many were removed.
    pub fn clear_bookmarks(&mut self) -> usize {
        let count = self.session.bookmarks.list().len();
        self.session.bookmarks.clear();
        count
    }

    /// Computes line, word, character, and byte counts for the selection(s) or full document.
    pub fn word_count(&self) -> Result<TextStats, WebError> {
        self.session
            .cursors
            .compute_text_stats(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Cycles enclosing quotes (`"` -> `'` -> `` ` `` -> `"`) for each cursor/selection.
    pub fn cycle_quotes(&mut self) -> Result<bool, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_cycle_quotes_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.cycle_quotes", edits, after, false)?;
        Ok(true)
    }

    /// Collapses runs of horizontal whitespace into single spaces.
    pub fn collapse_whitespace(&mut self) -> Result<bool, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_collapse_whitespace_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.collapse_whitespace", edits, after, false)?;
        Ok(true)
    }

    /// Deletes every bookmarked line and clears the deleted bookmark anchors.
    pub fn delete_bookmarked_lines(&mut self) -> Result<usize, WebError> {
        let (edits, deleted) = srx_editor::build_delete_bookmarked_lines_edits(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let after = map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
        self.apply_cursor_edits("editor.delete_bookmarked_lines", edits, after, false)?;
        self.session.bookmarks.clear();
        Ok(deleted)
    }

    /// Replaces bookmarks with one anchor on each previously unbookmarked line.
    pub fn invert_bookmarks(&mut self) -> usize {
        srx_editor::invert_bookmarks_in_buffer(&self.session.buffer, &mut self.session.bookmarks)
    }

    /// Removes the innermost matching delimiter pair around each selection.
    pub fn unwrap_delimiters(&mut self) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_unwrap_delimiters_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let pairs = edits.len() / 2;
        self.apply_cursor_edits("editor.unwrap_delimiters", edits, after, false)?;
        Ok(pairs)
    }

    /// Toggles recognized opposite word pairs at each selection or caret.
    pub fn toggle_word(&mut self) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_word_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.apply_cursor_edits("editor.toggle_word", edits, after, false)?;
        Ok(count)
    }

    /// Sorts or reverses non-overlapping multi-cursor selection texts.
    pub fn sort_selections(&mut self, reverse: bool) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_sort_selections_edits(&self.session.buffer, reverse)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if reverse {
            "editor.reverse_selections"
        } else {
            "editor.sort_selections"
        };
        self.apply_cursor_edits(label, edits, after, false)?;
        Ok(count)
    }

    /// Deletes every unbookmarked line (no-op when bookmarks are empty) and re-anchors remaining lines.
    pub fn delete_unbookmarked_lines(&mut self) -> Result<usize, WebError> {
        let (edits, deleted) = srx_editor::build_delete_unbookmarked_lines_edits(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let after = map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
        self.apply_cursor_edits("editor.delete_unbookmarked_lines", edits, after, false)?;
        let _ = srx_editor::reanchor_bookmarks_on_all_lines(
            &self.session.buffer,
            &mut self.session.bookmarks,
        );
        Ok(deleted)
    }

    /// Toggles a trailing `suffix` character (e.g. `,` or `;`) on every non-blank touched line.
    pub fn toggle_line_suffix(&mut self, suffix: char) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_line_suffix_edits(&self.session.buffer, suffix)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if suffix == ',' {
            "editor.toggle_trailing_comma"
        } else {
            "editor.toggle_trailing_semicolon"
        };
        self.apply_cursor_edits(label, edits, after, false)?;
        Ok(count)
    }

    /// Aligns the first standalone `delim` (`=` or `:`) across touched or contiguous lines.
    pub fn align_on_delimiter(&mut self, delim: char) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_align_on_delimiter_edits(&self.session.buffer, delim)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if delim == '=' {
            "editor.align_on_equals"
        } else {
            "editor.align_on_colon"
        };
        self.apply_cursor_edits(label, edits, after, false)?;
        Ok(count)
    }

    /// Extracts all bookmarked lines joined with `'\n'` and caches them in the island clipboard.
    pub fn copy_bookmarked_lines(&mut self) -> Result<String, WebError> {
        let (text, count) = srx_editor::build_extract_bookmarked_lines_text(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if count > 0 {
            self.clipboard = Some(srx_editor::CopyCutPayload {
                text: text.clone(),
                whole_line: true,
            });
        }
        Ok(text)
    }

    /// Removes secondary cursors whose selected text duplicates an earlier selection.
    pub fn unique_selections(&mut self) -> Result<usize, WebError> {
        self.session
            .cursors
            .deduplicate_selections_by_text(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Cycles enclosing brackets (`()` -> `[]` -> `{}` -> `()`) for each cursor or selection.
    pub fn cycle_brackets(&mut self) -> Result<bool, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_cycle_brackets_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.cycle_brackets", edits, after, false)?;
        Ok(true)
    }

    /// Shrinks each non-empty selection to remove leading and trailing whitespace.
    pub fn trim_selections(&mut self) -> Result<usize, WebError> {
        self.session
            .cursors
            .trim_selections_whitespace(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Cuts all bookmarked lines into the island clipboard after secret scanning and before deletion.
    pub fn cut_bookmarked_lines(&mut self) -> Result<String, WebError> {
        let (text, count) = srx_editor::build_extract_bookmarked_lines_text(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if count == 0 {
            return Ok(String::new());
        }
        let matcher = srx_kit::LinearSecretMatcher::default();
        if let srx_kit::ScrubStatus::SecretFound { .. } =
            srx_kit::SecretMatcher::scan(&matcher, text.as_bytes())
        {
            return Err(WebError::BadRequest(
                "Cut blocked: secret token detected.".to_owned(),
            ));
        }
        let _ = self.delete_bookmarked_lines()?;
        self.clipboard = Some(srx_editor::CopyCutPayload {
            text: text.clone(),
            whole_line: true,
        });
        Ok(text)
    }

    /// Drops empty carets when at least one non-empty selection exists.
    pub fn drop_empty_selections(&mut self) -> usize {
        self.session.cursors.drop_empty_selections()
    }

    /// Rotates text across non-overlapping selections forward or backward.
    pub fn rotate_selections(&mut self, forward: bool) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_rotate_selections_edits(&self.session.buffer, forward)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if forward {
            "editor.rotate_selections_forward"
        } else {
            "editor.rotate_selections_backward"
        };
        self.apply_cursor_edits(label, edits, after, false)?;
        Ok(count)
    }

    /// Wraps each non-overlapping selection (or word under caret) with `open` and `close`.
    pub fn wrap_selections(&mut self, open: char, close: char) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_wrap_selections_edits(&self.session.buffer, open, close)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.apply_cursor_edits("editor.wrap_selections", edits, after, false)?;
        Ok(count)
    }

    /// Shrinks each selection of length `>= 2` by one char on each side.
    pub fn shrink_selections(&mut self) -> usize {
        self.session.cursors.shrink_selections_by_one()
    }

    /// Expands each selection by one char on each side within buffer bounds.
    pub fn expand_selections(&mut self) -> usize {
        self.session
            .cursors
            .expand_selections_by_one(&self.session.buffer)
    }

    /// Collapses multiple cursors to the earliest selection in document order.
    pub fn keep_first_cursor(&mut self) -> bool {
        self.session.cursors.collapse_to_first_cursor()
    }

    /// Collapses multiple cursors to the latest selection in document order.
    pub fn keep_last_cursor(&mut self) -> bool {
        self.session.cursors.collapse_to_last_cursor()
    }

    /// Selects each touched line's non-whitespace content (excluding leading spaces/tabs and EOL).
    pub fn select_line_contents(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .select_line_contents(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Extends each selection head to end of line (`to_end`) or smart beginning of line.
    pub fn select_to_line_boundary(&mut self, to_end: bool) -> Result<bool, WebError> {
        self.session
            .cursors
            .select_to_line_boundary(&self.session.buffer, to_end)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Extends each selection head to end of document (`to_end`) or start of document.
    pub fn select_to_doc_boundary(&mut self, to_end: bool) -> Result<bool, WebError> {
        self.session
            .cursors
            .select_to_doc_boundary(&self.session.buffer, to_end)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Collapses each selection to its ordered end (`to_end`) or ordered start,
    /// retaining all distinct cursors.
    pub fn collapse_selections_to_edge(&mut self, to_end: bool) -> bool {
        self.session.cursors.collapse_selections_to_edge(to_end)
    }

    /// Drops the earliest cursor/selection when more than one exists.
    pub fn drop_first_cursor(&mut self) -> bool {
        self.session.cursors.drop_first_cursor()
    }

    /// Keeps only even-indexed (`keep_odd == false`) or odd-indexed (`keep_odd == true`)
    /// cursors in 0-based order, returning how many cursors were dropped.
    pub fn keep_alternating_cursors(&mut self, keep_odd: bool) -> usize {
        self.session.cursors.keep_alternating_cursors(keep_odd)
    }

    /// Splits each non-empty selection into word selections (alphanumeric or `_`).
    pub fn split_selections_into_words(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .split_selections_into_words(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Splits each non-empty selection into single-character selections.
    pub fn split_selections_into_chars(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .split_selections_into_chars(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Duplicates each non-empty non-overlapping selection inline right after itself.
    pub fn duplicate_selections(&mut self) -> Result<usize, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_duplicate_selections_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.apply_cursor_edits("editor.duplicate_selections", edits, after, false)?;
        Ok(count)
    }

    /// Creates rectangular column-box multi-cursor selections across lines and columns.
    pub fn column_box_select(
        &mut self,
        start_line: u64,
        end_line: u64,
        start_col: usize,
        end_col: usize,
    ) -> Result<usize, WebError> {
        let state = MultiCursorState::column_box_select(
            &self.session.buffer,
            start_line,
            end_line,
            start_col,
            end_col,
            MAX_MULTI_CURSOR_LIMIT,
        )
        .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let count = state.selections.len();
        self.session.cursors = state;
        Ok(count)
    }

    /// Inverts all non-empty selected character spans across the active buffer.
    pub fn invert_selection(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .invert_selection(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Expands every selection to its enclosing contiguous paragraph.
    pub fn expand_selection_to_paragraph(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .expand_selection_to_paragraph(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Replaces each selection in ascending order with `start + i * step`.
    pub fn insert_sequence(&mut self, start: i64, step: i64) -> Result<bool, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_insert_sequence_edits(&self.session.buffer, start, step)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.insert_sequence", edits, after, false)?;
        Ok(true)
    }

    /// Captures all active caret offsets as Sublime marks.
    pub fn set_mark(&mut self) -> usize {
        self.session.marks = self.session.cursors.capture_marks();
        self.session.marks.len()
    }

    /// Extends each selection anchor to its paired Sublime mark.
    pub fn select_to_mark(&mut self) -> bool {
        self.session
            .cursors
            .select_to_marks(&self.session.buffer, &self.session.marks)
    }

    /// Swaps each caret with its paired Sublime mark.
    pub fn swap_with_mark(&mut self) -> bool {
        self.session
            .cursors
            .swap_with_marks(&self.session.buffer, &mut self.session.marks)
    }

    /// Deletes from each caret to its paired Sublime mark and clears marks.
    pub fn delete_to_mark(&mut self) -> Result<bool, WebError> {
        let Some((edits, after)) = self
            .session
            .cursors
            .build_delete_to_marks_edits(&self.session.buffer, &self.session.marks)
            .map_err(|e| WebError::BadRequest(e.to_string()))?
        else {
            return Ok(false);
        };
        self.session.marks.clear();
        self.apply_cursor_edits("editor.delete_to_mark", edits, after, false)?;
        Ok(true)
    }

    /// Clears all stored Sublime marks.
    pub fn clear_mark(&mut self) -> bool {
        let had = !self.session.marks.is_empty();
        self.session.marks.clear();
        had
    }

    /// Pastes `text` across active cursors while matching target line indentation.
    pub fn paste_and_indent_text(&mut self, text: &str) -> Result<(), WebError> {
        if text.chars().any(srx_proto::is_bidi_override) {
            return Err(WebError::BadRequest(
                "BiDi override character rejected in paste input".to_owned(),
            ));
        }
        let (edits, after) = self
            .session
            .cursors
            .build_paste_and_indent_edits(&self.session.buffer, text)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("editor.paste_and_indent", edits, after, false)
    }

    /// Inserts the closing HTML/XML/JSX tag matching the innermost unclosed open tag.
    pub fn close_tag(&mut self) -> Result<bool, WebError> {
        let Some((edits, after)) = self
            .session
            .cursors
            .build_close_tag_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edits("editor.close_tag", edits, after, false)?;
        Ok(true)
    }

    /// Expands each selection progressively across enclosing HTML/XML/JSX tags.
    pub fn expand_selection_to_tag(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .expand_selection_to_tag(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Returns the active wrap column derived from the first configured ruler (default `80`).
    #[must_use]
    pub fn active_wrap_width(&self) -> usize {
        self.rulers
            .first()
            .copied()
            .map(usize::from)
            .unwrap_or(80)
            .clamp(1, 500)
    }

    /// Sets the active ruler column (or clears all rulers when `None`).
    pub fn set_ruler_column(&mut self, col: Option<u16>) {
        self.rulers = col.map(|c| vec![c.clamp(1, 500)]).unwrap_or_default();
    }

    /// Applies a pure-Rust Base64, URL, or HTML text codec across selections.
    pub fn transform_text_codec(&mut self, op: TextCodecOp) -> Result<bool, WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_text_codec_edits(&self.session.buffer, op)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edits("editor.text_codec", edits, after, false)?;
        Ok(true)
    }

    /// Expands every selection to its enclosing word (or punctuation run).
    pub fn expand_selection_to_word(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .expand_selection_to_word(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Expands every selection to its enclosing bracket pair.
    pub fn expand_selection_to_brackets(&mut self) -> Result<bool, WebError> {
        self.session
            .cursors
            .jump_to_matching_bracket(&self.session.buffer, true)
            .map_err(|e| WebError::BadRequest(e.to_string()))
    }

    /// Wraps selected text (or entire buffer when empty) to [`Self::active_wrap_width`].
    pub fn wrap_paragraph(&mut self) -> Result<bool, WebError> {
        let range = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .filter(|sel| !sel.is_empty())
            .and_then(|sel| {
                let (s, e) = sel.ordered();
                let sb = self.session.buffer.char_to_byte(s).ok()?;
                let eb = self.session.buffer.char_to_byte(e).ok()?;
                Some(sb..eb)
            })
            .unwrap_or_else(|| ByteOffset(0)..self.session.buffer.len_bytes());
        let width = self.active_wrap_width();
        let edits = srx_editor::wrap_paragraph_edits(&self.session.buffer, range, width)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let changed = edits.iter().any(|edit| {
            self.session
                .buffer
                .slice_utf8(edit.range.clone())
                .ok()
                .as_deref()
                != Some(edit.replacement.as_str())
        });
        if changed {
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_cursor_edits("editor.wrap_paragraph", edits, after, false)?;
        }
        Ok(changed)
    }

    /// Wraps each selection in `<tag>...</tag>` with paired tag-name selections.
    pub fn wrap_with_tag(&mut self, tag: &str) -> Result<(), WebError> {
        let (edits, after) = self
            .session
            .cursors
            .build_wrap_with_tag_edits(&self.session.buffer, tag)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.apply_cursor_edits("editor.wrap_with_tag", edits, after, false)
    }

    /// Swaps `anchor` and `head` on every non-empty selection.
    pub fn flip_selections(&mut self) -> bool {
        self.session.cursors.flip_selections()
    }

    /// Aligns multi-line cursors with spaces to the rightmost column.
    pub fn align_cursors(&mut self) -> Result<bool, WebError> {
        let Some((edits, after)) = self
            .session
            .cursors
            .build_align_cursors_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edits("editor.align_cursors", edits, after, false)?;
        Ok(true)
    }

    /// Increments or decrements integers at every cursor/selection by `step`.
    pub fn increment_number(&mut self, step: i64) -> Result<bool, WebError> {
        let Some((edits, after)) = self
            .session
            .cursors
            .build_increment_number_edits(&self.session.buffer, step)
            .map_err(|e| WebError::BadRequest(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edits("editor.increment_number", edits, after, false)?;
        Ok(true)
    }

    /// Evaluates arithmetic expressions across selections or substitutes `x` and cursor index `i`.
    pub fn evaluate_arithmetic(&mut self, override_expr: Option<&str>) -> Result<bool, WebError> {
        let Some((edits, after)) = self
            .session
            .cursors
            .build_arithmetic_edits(&self.session.buffer, override_expr)
            .map_err(|e| WebError::BadRequest(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edits("editor.evaluate_arithmetic", edits, after, false)?;
        Ok(true)
    }

    /// Joins soft-wrapped lines inside paragraphs while preserving blank separator lines.
    pub fn unwrap_paragraph(&mut self) -> Result<bool, WebError> {
        let range = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .filter(|sel| !sel.is_empty())
            .and_then(|sel| {
                let (s, e) = sel.ordered();
                let sb = self.session.buffer.char_to_byte(s).ok()?;
                let eb = self.session.buffer.char_to_byte(e).ok()?;
                Some(sb..eb)
            })
            .unwrap_or_else(|| ByteOffset(0)..self.session.buffer.len_bytes());
        let edits = srx_editor::unwrap_paragraph_edits(&self.session.buffer, range)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let changed = edits.iter().any(|edit| {
            self.session
                .buffer
                .slice_utf8(edit.range.clone())
                .ok()
                .as_deref()
                != Some(edit.replacement.as_str())
        });
        if changed {
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_cursor_edits("editor.unwrap_paragraph", edits, after, false)?;
        }
        Ok(changed)
    }

    /// Strips leading ASCII spaces and tabs from every line in the buffer.
    pub fn trim_leading_whitespace(&mut self) -> Result<usize, WebError> {
        let edits = srx_editor::build_trim_leading_whitespace_edits(&self.session.buffer)
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        let count = edits.len();
        if count > 0 {
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_cursor_edits("editor.trim_leading_whitespace", edits, after, false)?;
        }
        Ok(count)
    }

    /// Removes the most recently added secondary cursor.
    pub fn pop_last_cursor(&mut self) -> bool {
        self.session.cursors.pop_last_cursor()
    }

    /// Undoes the active transaction.
    pub fn undo(&mut self) -> Result<bool, WebError> {
        let changed = self
            .session
            .undo()
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if changed {
            self.dirty = !self.session.undo.is_at_saved_checkpoint();
        }
        Ok(changed)
    }

    /// Redoes the active transaction.
    pub fn redo(&mut self) -> Result<bool, WebError> {
        let changed = self
            .session
            .redo()
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        if changed {
            self.dirty = !self.session.undo.is_at_saved_checkpoint();
        }
        Ok(changed)
    }

    /// Steps back one cursor selection snapshot without changing text.
    pub fn soft_undo(&mut self) -> bool {
        self.session.soft_undo()
    }

    /// Steps forward one cursor selection snapshot without changing text.
    pub fn soft_redo(&mut self) -> bool {
        self.session.soft_redo()
    }

    /// Toggles a bookmark on `line` and returns `true` when inserted.
    pub fn toggle_bookmark(&mut self, line: u32) -> bool {
        let byte = self
            .session
            .buffer
            .line_byte_range(line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        self.session.bookmarks.toggle(byte)
    }

    /// Runs linear-time regex find across the in-memory buffer.
    pub fn find_regex(&self, pattern: &str, case_sensitive: bool) -> Result<usize, FindError> {
        let matches = find_regex_in_buffer(&self.session.buffer, pattern, case_sensitive, 512)?;
        Ok(matches.len())
    }

    /// Runs linear-time regex replace-all capped to `MAX_REPLACE_EXPANDED_COMPACT_BYTES` (`4 MiB`).
    pub fn replace_regex_all(
        &mut self,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Result<usize, FindError> {
        let edits = build_regex_replace_edits(
            &self.session.buffer,
            pattern,
            replacement,
            case_sensitive,
            MAX_REPLACE_EXPANDED_COMPACT_BYTES,
        )?;
        let count = edits.len();
        if count > 0 {
            let ts = self.edit_ts_seq;
            self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
            // Undo history keeps `after`, so redo restores these mapped cursors.
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            let _ = self
                .session
                .apply_edits("regex-replace-all", edits, after, ts, false)
                .map_err(|e| FindError::InvalidRegex(e.to_string()))?;
            self.dirty = true;
        }
        Ok(count)
    }

    /// Parses a compound Goto Anything query with caller-injected `path_exists`.
    pub fn parse_goto_anything(
        &self,
        query: &str,
        path_exists: impl Fn(&str) -> bool,
    ) -> CompoundGotoQuery {
        CompoundGotoQuery::parse(query, path_exists)
    }

    /// Expands a snippet template (`<= 64 KiB`) at the primary caret and returns its tabstop count.
    pub fn expand_snippet_template(&mut self, template: &str) -> Result<usize, WebError> {
        const MAX_WEB_SNIPPET_TEMPLATE_BYTES: usize = 64 * 1024;
        if template.len() > MAX_WEB_SNIPPET_TEMPLATE_BYTES {
            return Err(WebError::BadRequest(
                "snippet template exceeds 64 KiB cap".to_owned(),
            ));
        }
        let ctx = SnippetContext {
            filename: Some(self.rel_path.clone()),
            clipboard: None,
            selected_text: None,
        };
        let expanded = expand_snippet(template, ByteOffset(0), &ctx);
        self.insert_text(&expanded.text)?;
        Ok(expanded.tabstops.len())
    }
}

/// Moves each cursor offset through a batch of edits on `buffer`. The edits must not overlap.
///
/// `buffer` holds the text before the edits. An offset at or before an edit start does not
/// move. An offset inside the replaced range moves to the end of the replacement. An offset
/// at or after the edit end moves by the length change. Each offset then clamps to the new
/// text length, and [`MultiCursorState::normalize_with_cap`] merges duplicate cursors.
fn map_cursors_through_edits(
    buffer: &RopeBuffer,
    cursors: &MultiCursorState,
    edits: &[TextEdit],
) -> MultiCursorState {
    // Each span is (start, end, replacement length) in chars.
    let mut spans: Vec<(u64, u64, u64)> = edits
        .iter()
        .map(|edit| {
            let start = buffer.byte_to_char(edit.range.start).map_or(0, |c| c.0);
            let end = buffer
                .byte_to_char(edit.range.end)
                .map_or(start, |c| c.0)
                .max(start);
            (start, end, edit.replacement.chars().count() as u64)
        })
        .collect();
    spans.sort_unstable();
    let new_len = spans
        .iter()
        .fold(buffer.len_chars().0, |len, &(start, end, repl)| {
            len.saturating_sub(end - start).saturating_add(repl)
        });
    let map = |offset: CharOffset| -> CharOffset {
        let mut delta: i128 = 0;
        for &(start, end, repl) in &spans {
            if offset.0 <= start {
                break;
            }
            if offset.0 < end {
                let moved = i128::from(start) + delta + i128::from(repl);
                return CharOffset(u64::try_from(moved).unwrap_or(0).min(new_len));
            }
            delta += i128::from(repl) - i128::from(end - start);
        }
        let moved = i128::from(offset.0) + delta;
        CharOffset(u64::try_from(moved).unwrap_or(0).min(new_len))
    };
    let mut after = MultiCursorState {
        primary: cursors.primary,
        selections: cursors
            .selections
            .iter()
            .map(|sel| CursorSelection {
                anchor: map(sel.anchor),
                head: map(sel.head),
                preferred_col: None,
            })
            .collect(),
    };
    after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
    after
}

/// Headless `wasm32`-clean runtime coordinating responsive layout, `GlyphGrid`, WebGPU failover,
/// and optional 10-foot TV directional focus (`FF-080`, `FF-106`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebClientRuntime {
    pub failover: WebGpuFailoverState,
    pub grid: GlyphGrid,
    pub viewport_width_px: u32,
    pub viewport_height_px: u32,
    pub breakpoint: BreakpointClass,
    pub tv_focus: Option<TvFocusProfile>,
    pub morph_engine: MorphPolicyEngine,
    pub morph_slider: MorphSliderState,
    pub host_snapshot: HostCapabilitySnapshot,
    pub effect_intent: EffectIntent,
    pub terminal_cursor: srx_kit::TerminalCursorTracker,
    last_morph_now_ms: u64,
}

impl WebClientRuntime {
    /// Creates a new web client runtime configured for `viewport_width_px` x `viewport_height_px`.
    pub fn new(
        viewport_width_px: u32,
        viewport_height_px: u32,
        webgpu_available: bool,
        tv_mode: bool,
    ) -> Self {
        let breakpoint = BreakpointClass::from_width_px(viewport_width_px);
        let tv_focus = if tv_mode {
            let mut profile = TvFocusProfile::wallboard_1080p();
            profile.screen_w = viewport_width_px;
            profile.screen_h = viewport_height_px;
            Some(profile)
        } else {
            None
        };
        let tier_range = TierRange::new(
            FidelityProfile::Flat,
            if tv_mode {
                FidelityProfile::Flat
            } else {
                FidelityProfile::Layered
            },
        );
        let mut morph_engine = MorphPolicyEngine::new(tier_range);
        let host_snapshot = HostCapabilitySnapshot {
            display_refresh_mhz: DEFAULT_REFRESH_MHZ,
            gpu_kind: if webgpu_available && !tv_mode {
                GpuAdapterKind::Discrete
            } else {
                GpuAdapterKind::Software
            },
            supports_verified_backdrop_blur: webgpu_available && !tv_mode,
            power_source: PowerSource::Ac,
            thermal_state: ThermalLevel::Nominal,
            remote_session: RemoteKind::Local,
            true_black_oled: tv_mode,
            health: ProbeHealthMap {
                gpu: if webgpu_available {
                    ProbeHealth::Live
                } else {
                    ProbeHealth::Unsupported
                },
                memory: ProbeHealth::Live,
                display: ProbeHealth::Live,
                ..ProbeHealthMap::default()
            },
            ..HostCapabilitySnapshot::default()
        };
        let mut morph_slider = MorphSliderState::default();
        let effect_intent = morph_engine.evaluate(&host_snapshot, &morph_slider, &[], 0);
        morph_slider.active_profile = effect_intent.profile;
        Self {
            failover: WebGpuFailoverState::new(webgpu_available),
            grid: GlyphGrid::new(80, 24),
            viewport_width_px,
            viewport_height_px,
            breakpoint,
            tv_focus,
            morph_engine,
            morph_slider,
            host_snapshot,
            effect_intent,
            terminal_cursor: srx_kit::TerminalCursorTracker::new(),
            last_morph_now_ms: 0,
        }
    }

    /// Applies a `CMD_SESSION_READ_V2` response to the glyph grid and cursor tracker.
    pub fn apply_terminal_read_v2(
        &mut self,
        resp: &srx_proto::SessionReadV2Resp,
    ) -> srx_kit::CursorUpdate {
        let fg = GlyphCell::default().fg_rgba;
        let update = self.terminal_cursor.apply(resp);
        match update {
            srx_kit::CursorUpdate::Reset(_) => {
                self.grid.clear();
                if !resp.data_utf8.is_empty() {
                    self.grid.write_utf8_stream(&resp.data_utf8, fg);
                }
            }
            srx_kit::CursorUpdate::Append => {
                self.grid.write_utf8_stream(&resp.data_utf8, fg);
            }
            srx_kit::CursorUpdate::StateChange | srx_kit::CursorUpdate::Idle => {}
        }
        update
    }

    /// Updates viewport dimensions, glyph grid, responsive breakpoint, and TV overscan viewport.
    pub fn resize(&mut self, width_px: u32, height_px: u32) {
        self.viewport_width_px = width_px;
        self.viewport_height_px = height_px;
        self.breakpoint = BreakpointClass::from_width_px(width_px);
        let grid_cols = (width_px / 8).clamp(20, 240) as u16;
        let grid_rows = (height_px / 16).clamp(10, 120) as u16;
        self.grid.resize(grid_cols, grid_rows);
        if let Some(profile) = self.tv_focus.as_mut() {
            profile.screen_w = width_px;
            profile.screen_h = height_px;
        }
    }

    /// Handles `GPUDevice.lost` using an accumulated monotonic timestamp.
    pub fn on_gpu_device_lost(&mut self, reinit_elapsed_ms: u64) -> WebRenderBackend {
        let now_ms = self.last_morph_now_ms.saturating_add(reinit_elapsed_ms);
        self.on_gpu_device_lost_at(reinit_elapsed_ms, now_ms)
    }

    /// Handles `GPUDevice.lost` with an explicit monotonic `now_ms` separated from `reinit_elapsed_ms`.
    pub fn on_gpu_device_lost_at(
        &mut self,
        reinit_elapsed_ms: u64,
        now_ms: u64,
    ) -> WebRenderBackend {
        self.last_morph_now_ms = self.last_morph_now_ms.max(now_ms);
        let _ = self.failover.on_device_lost(reinit_elapsed_ms);
        if self.failover.backend != WebRenderBackend::WebGpu {
            self.host_snapshot.gpu_kind = GpuAdapterKind::Software;
            self.host_snapshot.supports_verified_backdrop_blur = false;
            self.host_snapshot.health.gpu = ProbeHealth::Degraded;
            self.effect_intent = self.morph_engine.evaluate(
                &self.host_snapshot,
                &self.morph_slider,
                &[],
                self.last_morph_now_ms,
            );
            self.morph_slider.active_profile = self.effect_intent.profile;
        }
        self.failover.backend
    }

    /// Re-evaluates adaptive fidelity policy with the supplied monotonic millisecond timestamp.
    pub fn evaluate_morph(&mut self, now_ms: u64) -> EffectIntent {
        self.last_morph_now_ms = self.last_morph_now_ms.max(now_ms);
        let intent =
            self.morph_engine
                .evaluate(&self.host_snapshot, &self.morph_slider, &[], now_ms);
        self.morph_slider.active_profile = intent.profile;
        self.effect_intent = intent;
        intent
    }

    /// Updates the Morph Level Slider on non-TV web sessions and re-evaluates policy.
    pub fn set_morph_slider(
        &mut self,
        auto: bool,
        level_pct: u8,
        preferred_profile: Option<FidelityProfile>,
        now_ms: u64,
    ) -> Result<EffectIntent, SurfaceError> {
        self.authorize_mutation()?;
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct.min(100);
        self.morph_slider.preferred_profile = if auto { None } else { preferred_profile };
        self.morph_engine.reset_backoff();
        Ok(self.evaluate_morph(now_ms))
    }

    /// Updates the reported display refresh rate in millihertz and re-evaluates morph policy.
    pub fn update_web_display_refresh_mhz(
        &mut self,
        refresh_mhz: u32,
        now_ms: u64,
    ) -> EffectIntent {
        self.host_snapshot.display_refresh_mhz = if refresh_mhz == 0 {
            DEFAULT_REFRESH_MHZ
        } else {
            refresh_mhz
        };
        self.host_snapshot.health.display = ProbeHealth::Live;
        self.evaluate_morph(now_ms)
    }

    /// Records one active web frame duration in microseconds and re-evaluates morph policy.
    pub fn record_web_frame_time_us(&mut self, frame_us: u64, now_ms: u64) -> EffectIntent {
        self.morph_engine.record_frame_time_us(frame_us, now_ms);
        self.evaluate_morph(now_ms)
    }

    /// Moves 10-foot directional focus when running in TV mode.
    pub fn step_tv_focus(&mut self, dir: DpadDir) -> Option<u64> {
        self.tv_focus.as_mut().and_then(|profile| profile.step(dir))
    }

    /// Rejects all mutating actions on TV kiosk surfaces (`INV-SURF-10`).
    pub fn authorize_mutation(&self) -> Result<(), SurfaceError> {
        if let Some(profile) = self.tv_focus.as_ref() {
            profile.authorize_action(true)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod editor_island_tests {
    use super::*;

    #[test]
    fn web_editor_island_edits_undo_regex_bookmarks_and_index_hygiene() {
        let mut island = WebEditorIsland::open_text("src/app.rs", "let x = 1;\nlet y = 2;\n");
        assert!(!island.is_large_file_mode());
        assert!(island.insert_text("// head\n").is_ok());
        assert!(island.dirty);
        assert!(island.text().starts_with("// head\n"));
        assert!(island.soft_undo());
        assert!(island.soft_redo());
        assert!(island.undo().unwrap_or(false));
        assert!(island.redo().unwrap_or(false));

        let found = island.find_regex(r"[0-9]+", false).unwrap_or(0);
        assert_eq!(found, 2);
        let replaced = match island.replace_regex_all(r"([0-9]+)", "#$1", false) {
            Ok(n) => n,
            Err(err) => panic!("regex replace failed: {err}"),
        };
        assert_eq!(replaced, 2);
        assert!(island.text().contains("#1"));
        assert!(island.toggle_bookmark(0));

        let stops = island
            .expand_snippet_template("fn ${1:name}() {$0}")
            .unwrap_or_else(|e| panic!("snippet expansion failed: {e}"));
        assert_eq!(stops, 1);
        assert!(island.text().contains("fn name() {}"));
        assert!(
            island
                .expand_snippet_template(&"a".repeat(65 * 1024))
                .is_err()
        );

        let index_html = include_str!("../index.html");
        assert!(validate_bundle_hygiene(index_html).is_ok());
        assert!(index_html.contains("href=\"/editor\""));
        assert!(index_html.contains("href=\"/assets/app.css\""));
        assert!(index_html.contains("href=\"/assets/theme/sharbh/dark/std.css\""));
        assert!(!index_html.contains("style="));
        assert!(!index_html.contains("unsafe-inline"));
    }

    #[test]
    fn web_client_runtime_morph_policy_failover_and_tv_readonly() {
        let mut rt = WebClientRuntime::new(1440, 900, true, false);
        assert_eq!(rt.effect_intent.profile, FidelityProfile::Balanced);

        // Promote to Layered at 144 Hz after stability window.
        let _ = rt.update_web_display_refresh_mhz(144_000, 0);
        let promoted = rt.evaluate_morph(6_000);
        assert_eq!(promoted.profile, FidelityProfile::Layered);

        // Sustained slow frames demote below Layered.
        let mut now_ms = 6_250u64;
        while now_ms <= 11_250 {
            let _ = rt.record_web_frame_time_us(30_000, now_ms);
            now_ms += 250;
        }
        assert!((rt.effect_intent.profile as u8) < (FidelityProfile::Layered as u8));

        // GPUDevice.lost failover past reinit budget clamps immediately to Flat with zero blur.
        let backend = rt.on_gpu_device_lost(12_000);
        assert_eq!(backend, WebRenderBackend::Canvas2dFallback);
        assert_eq!(rt.effect_intent.profile, FidelityProfile::Flat);
        assert!(!rt.effect_intent.blur_enabled);

        // TV kiosk mode locks to Flat and rejects slider mutation.
        let mut tv = WebClientRuntime::new(1920, 1080, true, true);
        assert_eq!(tv.effect_intent.profile, FidelityProfile::Flat);
        assert!(tv.host_snapshot.true_black_oled);
        assert_eq!(
            tv.set_morph_slider(false, 100, Some(FidelityProfile::Optical), 100),
            Err(SurfaceError::TvKioskReadOnly)
        );
    }

    #[test]
    fn web_client_runtime_apply_terminal_read_v2_handles_append_reset_state_and_idle() {
        let mut rt = WebClientRuntime::new(1440, 900, true, false);
        let r1 = srx_proto::SessionReadV2Resp {
            session_id: "s1".into(),
            generation: 10,
            next_seq: 5,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "hi".into(),
            alive: true,
            exit_code: None,
        };
        assert_eq!(
            rt.apply_terminal_read_v2(&r1),
            srx_kit::CursorUpdate::Append
        );
        assert_eq!(
            rt.grid.render_dom_accessibility_lines(),
            vec!["hi".to_owned()]
        );

        let r_idle = srx_proto::SessionReadV2Resp {
            data_utf8: String::new(),
            ..r1.clone()
        };
        assert_eq!(
            rt.apply_terminal_read_v2(&r_idle),
            srx_kit::CursorUpdate::Idle
        );

        let r_exit = srx_proto::SessionReadV2Resp {
            alive: false,
            exit_code: Some(0),
            data_utf8: String::new(),
            ..r1.clone()
        };
        assert_eq!(
            rt.apply_terminal_read_v2(&r_exit),
            srx_kit::CursorUpdate::StateChange
        );

        let r_reset = srx_proto::SessionReadV2Resp {
            generation: 11,
            next_seq: 2,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "new".into(),
            alive: true,
            exit_code: None,
            session_id: "s1".into(),
        };
        assert_eq!(
            rt.apply_terminal_read_v2(&r_reset),
            srx_kit::CursorUpdate::Reset(srx_kit::CursorResetReason::GenerationChanged)
        );
        assert_eq!(
            rt.grid.render_dom_accessibility_lines(),
            vec!["new".to_owned()]
        );
    }
}

#[cfg(test)]
mod issue_1291_tests {
    use super::*;

    const WHITE: [u8; 4] = [255, 255, 255, 255];

    fn cell_char(grid: &GlyphGrid, col: u16, row: u16) -> Option<char> {
        let idx = usize::from(row) * usize::from(grid.cols()) + usize::from(col);
        grid.cells.get(idx).map(|c| c.ch)
    }

    #[test]
    fn wide_glyph_that_does_not_fit_clears_the_last_column() {
        let mut grid = GlyphGrid::new(3, 1);
        assert_eq!(grid.write_str_at(0, 0, "xyz", WHITE), 3);
        assert_eq!(grid.write_str_at(0, 0, "ab中", WHITE), 2);
        assert_eq!(cell_char(&grid, 2, 0), Some(' '));
        assert_eq!(grid.render_dom_accessibility_lines(), vec!["ab".to_owned()]);
    }

    #[test]
    fn write_over_second_cell_of_wide_glyph_removes_the_glyph() {
        let mut grid = GlyphGrid::new(4, 1);
        assert_eq!(grid.write_str_at(0, 0, "中x", WHITE), 3);
        assert_eq!(grid.write_str_at(1, 0, "b", WHITE), 1);
        assert_eq!(cell_char(&grid, 0, 0), Some(' '));
        assert_eq!(cell_char(&grid, 1, 0), Some('b'));
        assert_eq!(cell_char(&grid, 2, 0), Some('x'));

        // A wide glyph at col 1 covers the second cell of the glyph at col 0 and the first
        // cell of the glyph at col 2. No old glyph stays.
        let mut grid = GlyphGrid::new(6, 1);
        assert_eq!(grid.write_str_at(0, 0, "中中", WHITE), 4);
        assert_eq!(grid.write_str_at(1, 0, "가", WHITE), 2);
        assert_eq!(cell_char(&grid, 0, 0), Some(' '));
        assert_eq!(cell_char(&grid, 1, 0), Some('가'));
        assert_eq!(cell_char(&grid, 2, 0), Some(' '));
        assert_eq!(cell_char(&grid, 3, 0), Some(' '));
    }

    #[test]
    fn resize_removes_wide_glyph_cut_by_the_new_edge() {
        let mut grid = GlyphGrid::new(6, 1);
        assert_eq!(grid.write_str_at(0, 0, "ab中d", WHITE), 5);
        grid.resize(3, 1);
        assert_eq!(cell_char(&grid, 2, 0), Some(' '));
        assert_eq!(grid.render_dom_accessibility_lines(), vec!["ab".to_owned()]);

        // A wide glyph inside the new size stays.
        let mut whole = GlyphGrid::new(6, 1);
        assert_eq!(whole.write_str_at(0, 0, "a中", WHITE), 3);
        whole.resize(3, 1);
        assert_eq!(cell_char(&whole, 1, 0), Some('中'));
    }

    fn sel(anchor: u64, head: u64) -> CursorSelection {
        CursorSelection {
            anchor: CharOffset(anchor),
            head: CharOffset(head),
            preferred_col: None,
        }
    }

    fn set_cursors(island: &mut WebEditorIsland, selections: Vec<CursorSelection>) {
        island.session.cursors = MultiCursorState {
            primary: 0,
            selections,
        };
    }

    fn anchors_and_heads(island: &WebEditorIsland) -> Vec<(u64, u64)> {
        island
            .session
            .cursors
            .selections
            .iter()
            .map(|s| (s.anchor.0, s.head.0))
            .collect()
    }

    fn replace_all(island: &mut WebEditorIsland, pattern: &str, replacement: &str) -> usize {
        match island.replace_regex_all(pattern, replacement, true) {
            Ok(n) => n,
            Err(err) => panic!("regex replace failed: {err}"),
        }
    }

    #[test]
    fn replace_regex_all_moves_cursor_after_an_earlier_edit() {
        let mut island = WebEditorIsland::open_text("notes.txt", "aaaa bbbb");
        set_cursors(&mut island, vec![sel(7, 7)]);
        assert_eq!(replace_all(&mut island, "a+", ""), 1);
        assert_eq!(island.text(), " bbbb");
        assert_eq!(anchors_and_heads(&island), vec![(3, 3)]);
    }

    #[test]
    fn replace_regex_all_keeps_carets_on_the_same_text() {
        // Caret 2 is at the match start. Caret 7 is before "y".
        let mut island = WebEditorIsland::open_text("notes.txt", "x aaaa y");
        set_cursors(&mut island, vec![sel(2, 2), sel(7, 7)]);
        assert_eq!(replace_all(&mut island, "a+", "QQ"), 1);
        assert_eq!(island.text(), "x QQ y");
        assert_eq!(anchors_and_heads(&island), vec![(2, 2), (5, 5)]);
    }

    #[test]
    fn replace_regex_all_moves_selection_ends_and_inside_offsets() {
        // The selection `5..9` covers "bbbb". After "a+" -> "" it is `1..5`.
        let mut island = WebEditorIsland::open_text("notes.txt", "aaaa bbbb");
        set_cursors(&mut island, vec![sel(5, 9)]);
        assert_eq!(replace_all(&mut island, "a+", ""), 1);
        assert_eq!(anchors_and_heads(&island), vec![(1, 5)]);

        // A caret inside a match moves to the end of its replacement. A caret before the
        // first match does not move. A caret after both matches moves by both changes.
        let mut island = WebEditorIsland::open_text("notes.txt", "x aaaa y bb z");
        set_cursors(&mut island, vec![sel(0, 0), sel(5, 5), sel(12, 12)]);
        assert_eq!(replace_all(&mut island, "a+|b+", "QQ"), 2);
        assert_eq!(island.text(), "x QQ y QQ z");
        assert_eq!(anchors_and_heads(&island), vec![(0, 0), (4, 4), (10, 10)]);
    }

    #[test]
    fn replace_regex_all_merges_cursors_at_the_same_offset() {
        let mut island = WebEditorIsland::open_text("notes.txt", "aaaa bbbb");
        set_cursors(&mut island, vec![sel(7, 7), sel(9, 9)]);
        assert_eq!(replace_all(&mut island, "[a-z]+", "x"), 2);
        assert_eq!(island.text(), "x x");
        assert_eq!(anchors_and_heads(&island), vec![(3, 3)]);
        assert_eq!(island.session.cursors.primary, 0);

        // Unsorted carets 9 and 7 both move to 3. Caret 1 moves to 1.
        let mut island = WebEditorIsland::open_text("notes.txt", "aaaa bbbb");
        set_cursors(&mut island, vec![sel(9, 9), sel(1, 1), sel(7, 7)]);
        assert_eq!(replace_all(&mut island, "[a-z]+", "x"), 2);
        assert_eq!(anchors_and_heads(&island), vec![(1, 1), (3, 3)]);
    }

    #[test]
    fn replace_regex_all_keeps_cursors_up_to_the_island_limit() {
        // The island allows more cursors than the default limit of 1,024.
        let text = "a\n".repeat(2_000);
        let mut island = WebEditorIsland::open_text("notes.txt", &text);
        let carets: Vec<CursorSelection> = (0..2_000u64).map(|i| sel(i * 2, i * 2)).collect();
        set_cursors(&mut island, carets);
        assert_eq!(replace_all(&mut island, "a", "bb"), 2_000);
        assert_eq!(island.session.cursors.selections.len(), 2_000);
    }

    #[test]
    fn replace_regex_all_undo_and_redo_restore_cursors_inside_the_text() {
        let mut island = WebEditorIsland::open_text("notes.txt", "aaaa bbbb");
        set_cursors(&mut island, vec![sel(7, 7)]);
        assert_eq!(replace_all(&mut island, "a+", ""), 1);
        assert_eq!(anchors_and_heads(&island), vec![(3, 3)]);

        assert!(matches!(island.undo(), Ok(true)));
        assert_eq!(island.text(), "aaaa bbbb");
        assert_eq!(anchors_and_heads(&island), vec![(7, 7)]);

        // Redo must not restore caret 7 in the 5-char text.
        assert!(matches!(island.redo(), Ok(true)));
        assert_eq!(island.text(), " bbbb");
        assert_eq!(anchors_and_heads(&island), vec![(3, 3)]);
    }

    #[test]
    fn wave5l_web_editor_island_multicursor_hygiene_and_clipboard()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut island = WebEditorIsland::open_text("lib.rs", "\tfoo   \n\tbar\t\n\tfoo");
        assert!(!island.indentation.use_spaces);
        assert_eq!(island.convert_indentation(true)?, 3);
        assert_eq!(island.trim_trailing_whitespace()?, 2);
        assert!(island.ensure_final_newline()?);
        assert!(island.set_line_ending(LineEnding::Crlf)?);
        assert_eq!(
            island.session.buffer.to_bytes(),
            b"    foo\r\n    bar\r\n    foo\r\n"
        );

        // Multi-cursor comment toggle and word wrap.
        island.select_all();
        island.toggle_line_comment()?;
        assert!(island.text().starts_with("    // foo"));
        island.toggle_line_comment()?;
        assert!(island.text().starts_with("    foo"));
        assert!(island.toggle_word_wrap());

        // Copy/cut/paste roundtrip.
        set_cursors(&mut island, vec![sel(4, 7)]);
        let copied = island.copy_selection()?;
        assert_eq!(copied, "foo");
        let cut = island.cut_selection()?;
        assert_eq!(cut, "foo");
        island.paste_text("baz")?;
        assert!(island.text().starts_with("    baz\n"));

        // Case transform and line sort.
        island.transform_case(CaseTransform::Upper)?;
        island.sort_lines(LinePermuteOp::SortAsc)?;
        assert!(island.text().contains("BAR") || island.text().contains("bar"));
        Ok(())
    }

    #[test]
    fn wave5m_web_editor_island_folds_and_line_boundary_ops()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut island = WebEditorIsland::open_text(
            "main.rs",
            "fn outer() {\n    if true {\n        let x = 1;\n    }\n}\n",
        );
        assert_eq!(island.fold_level(2), 1);
        assert!(island.folds.is_line_hidden(2));
        island.unfold_all();
        assert!(!island.folds.is_line_hidden(2));
        island.fold_all();
        assert!(island.folds.is_collapsed(0));

        let mut pair_island = WebEditorIsland::open_text("p.rs", "()");
        set_cursors(&mut pair_island, vec![sel(1, 1)]);
        pair_island.smart_backspace()?;
        assert_eq!(pair_island.text(), "");

        let mut line_island = WebEditorIsland::open_text("l.rs", "hello world");
        set_cursors(&mut line_island, vec![sel(5, 5)]);
        line_island.delete_to_line_boundary(true)?;
        assert_eq!(line_island.text(), "hello");

        let mut sw = WebEditorIsland::open_text("sw.rs", "HTTPServer_fooBar");
        set_cursors(&mut sw, vec![sel(0, 0)]);
        assert!(sw.move_subword(true, false)?);
        assert_eq!(anchors_and_heads(&sw), vec![(4, 4)]);
        assert!(sw.move_subword(true, true)?);
        assert_eq!(anchors_and_heads(&sw), vec![(4, 10)]);
        Ok(())
    }

    #[test]
    fn wave5o_web_editor_island_block_comment_and_expansion()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut island =
            WebEditorIsland::open_text("app.rs", "let s = \"hi\";\n    a();\n    b();\n");
        set_cursors(&mut island, vec![sel(0, 13)]);
        assert!(island.toggle_block_comment()?);
        assert!(island.text().starts_with("/* let s = \"hi\"; */"));
        assert!(island.toggle_block_comment()?);
        assert!(island.text().starts_with("let s = \"hi\";"));

        set_cursors(&mut island, vec![sel(10, 10)]);
        assert!(island.expand_selection_to_quotes()?);
        assert_eq!(anchors_and_heads(&island), vec![(9, 11)]);
        assert!(island.expand_selection_to_quotes()?);
        assert_eq!(anchors_and_heads(&island), vec![(8, 12)]);

        set_cursors(&mut island, vec![sel(19, 19)]);
        assert!(island.expand_selection_to_indentation()?);
        assert_eq!(anchors_and_heads(&island), vec![(14, 32)]);
        Ok(())
    }

    #[test]
    fn wave5p_web_editor_island_delete_word_bookmarks_and_box_select()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut island = WebEditorIsland::open_text("w.rs", "alpha beta\nHTTPServer_foo\nneedle\n");
        set_cursors(&mut island, vec![sel(10, 10)]);
        assert!(island.delete_word(false, false)?);
        assert!(island.text().starts_with("alpha \n"));
        set_cursors(&mut island, vec![sel(17, 17)]);
        assert!(island.delete_word(false, true)?);
        assert!(island.text().contains("HTTP_foo"));
        set_cursors(&mut island, vec![sel(18, 18)]);
        assert_eq!(island.extract_find_target()?.as_deref(), Some("needle"));
        assert!(island.toggle_bookmark(0));
        assert!(island.toggle_bookmark(2));
        assert_eq!(island.select_all_bookmarks(), 2);
        assert_eq!(island.column_box_select(0, 1, 0, 4)?, 2);
        Ok(())
    }

    #[test]
    fn wave5q_web_editor_island_invert_paragraph_sequence_and_ci_sort()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut island = WebEditorIsland::open_text("q.rs", "banana\nApple\ncherry\n\npara two\n");
        set_cursors(&mut island, vec![sel(2, 2)]);
        assert!(island.expand_selection_to_paragraph()?);
        assert_eq!(anchors_and_heads(&island), vec![(0, 20)]);
        assert!(island.invert_selection()?);
        assert_eq!(anchors_and_heads(&island), vec![(20, 30)]);
        set_cursors(&mut island, vec![sel(0, 20)]);
        island.sort_lines(LinePermuteOp::SortAscIgnoreCase)?;
        assert_eq!(island.text(), "\nApple\nbanana\ncherry\npara two\n");

        let mut seq = WebEditorIsland::open_text("n.txt", "a\nb\nc\n");
        set_cursors(&mut seq, vec![sel(0, 0), sel(2, 2), sel(4, 4)]);
        assert!(seq.insert_sequence(1, 1)?);
        assert_eq!(seq.text(), "1a\n2b\n3c\n");
        Ok(())
    }

    #[test]
    fn wave5r_web_editor_island_marks_paste_indent_tags_cases_and_remove_empty()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut marks = WebEditorIsland::open_text("m.rs", "hello world");
        set_cursors(&mut marks, vec![sel(2, 2)]);
        assert_eq!(marks.set_mark(), 1);
        set_cursors(&mut marks, vec![sel(7, 7)]);
        assert!(marks.select_to_mark());
        assert_eq!(anchors_and_heads(&marks), vec![(2, 7)]);
        assert!(marks.swap_with_mark());
        assert_eq!(anchors_and_heads(&marks), vec![(2, 2)]);
        assert!(marks.delete_to_mark()?);
        assert_eq!(marks.text(), "heorld");
        marks.set_mark();
        assert!(marks.clear_mark());

        let mut pi = WebEditorIsland::open_text("p.rs", "{\n    \n}");
        set_cursors(&mut pi, vec![sel(6, 6)]);
        pi.paste_and_indent_text("  a\n    b")?;
        assert_eq!(pi.text(), "{\n    a\n      b\n}");

        let mut tags = WebEditorIsland::open_text("t.html", "<div><p>hi</p></div>");
        set_cursors(&mut tags, vec![sel(9, 9)]);
        assert!(tags.expand_selection_to_tag()?);
        assert_eq!(anchors_and_heads(&tags), vec![(8, 10)]);
        assert!(tags.expand_selection_to_tag()?);
        assert_eq!(anchors_and_heads(&tags), vec![(5, 14)]);

        let mut close = WebEditorIsland::open_text("c.html", "<section><br>");
        set_cursors(&mut close, vec![sel(13, 13)]);
        assert!(close.close_tag()?);
        assert_eq!(close.text(), "<section><br></section>");

        let mut cases = WebEditorIsland::open_text("k.rs", "HTTPServer\n   \n\nend\n");
        set_cursors(&mut cases, vec![sel(0, 10)]);
        cases.transform_case(CaseTransform::Kebab)?;
        assert!(cases.text().starts_with("http-server\n"));
        cases.sort_lines(LinePermuteOp::RemoveEmpty)?;
        assert_eq!(cases.text(), "http-server\nend\n");
        Ok(())
    }

    #[test]
    fn validate_web_endpoint_blocks_encoded_and_loopback_traversal() {
        let allow = vec!["wss://relay.example.com".to_owned()];
        let ok_loopback = WebEndpointTarget {
            transport: WebTransportKind::WebSocket,
            url: "ws://127.0.0.1:8080/ws/v1".to_owned(),
            cert_validity_days: None,
            authenticated_session: true,
            register_service_worker: false,
        };
        assert!(validate_web_endpoint(&ok_loopback, EgressTier::AirgapLocal, &allow).is_ok());

        let ok_remote = WebEndpointTarget {
            transport: WebTransportKind::WebSocket,
            url: "wss://relay.example.com/ws/v1".to_owned(),
            cert_validity_days: None,
            authenticated_session: true,
            register_service_worker: false,
        };
        assert!(validate_web_endpoint(&ok_remote, EgressTier::InternetRelay, &allow).is_ok());

        for bad_url in [
            "ws://127.0.0.1:8080/../../admin",
            "ws://127.0.0.1:08080/ws/v1",
            "ws://127.0.0.1:8080/%2E./secret",
            "ws://127.0.0.1:8080/ws%0d%0aX-Injected:1",
            "wss://relay.example.com/%2e%2e/admin",
            "wss://relay.example.com/%2fadmin",
            "wss://relay.example.com/%5cadmin",
            "wss://relay.example.com/ws%00",
        ] {
            let target = WebEndpointTarget {
                transport: WebTransportKind::WebSocket,
                url: bad_url.to_owned(),
                cert_validity_days: None,
                authenticated_session: true,
                register_service_worker: false,
            };
            assert!(
                validate_web_endpoint(&target, EgressTier::InternetRelay, &allow).is_err(),
                "expected rejection for {bad_url}"
            );
        }
    }

    #[test]
    fn wave5s_web_editor_island_wrap_tag_flip_align_natural_number_and_rulers()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut wrap = WebEditorIsland::open_text("w.html", "hi");
        set_cursors(&mut wrap, vec![sel(0, 2)]);
        wrap.wrap_with_tag("p")?;
        assert_eq!(wrap.text(), "<p>hi</p>");
        assert!(wrap.flip_selections());

        let mut al = WebEditorIsland::open_text("a.txt", "a = 1\nlonger = 2");
        set_cursors(&mut al, vec![sel(2, 2), sel(13, 13)]);
        assert!(al.align_cursors()?);
        assert_eq!(al.text(), "a      = 1\nlonger = 2");

        let mut nat = WebEditorIsland::open_text("n.txt", "item100\nitem2\nitem10\n");
        nat.sort_lines(LinePermuteOp::SortNatural)?;
        assert_eq!(nat.text(), "item2\nitem10\nitem100\n");

        let mut blk = WebEditorIsland::open_text("b.txt", "a\n\n   \n\nb\n");
        blk.sort_lines(LinePermuteOp::CollapseBlank)?;
        assert_eq!(blk.text(), "a\n\nb\n");

        let mut num = WebEditorIsland::open_text("num.txt", "x = 009");
        set_cursors(&mut num, vec![sel(6, 6)]);
        assert!(num.increment_number(1)?);
        assert_eq!(num.text(), "x = 010");

        let mut r = WebEditorIsland::open_text(
            "wrap.txt",
            "one two three four five six seven eight nine ten eleven twelve",
        );
        r.set_ruler_column(Some(40));
        assert!(r.wrap_paragraph()?);
        assert!(r.text().lines().all(|l| l.chars().count() <= 40));
        r.set_ruler_column(None);
        assert!(r.rulers.is_empty());
        Ok(())
    }

    #[test]
    fn wave5t_web_editor_island_arithmetic_unwrap_sort_length_trim_and_pop()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ar = WebEditorIsland::open_text("a.txt", "10\n20\n30");
        set_cursors(&mut ar, vec![sel(0, 2), sel(3, 5), sel(6, 8)]);
        assert!(ar.evaluate_arithmetic(Some("x * 2 + i"))?);
        assert_eq!(ar.text(), "20\n41\n62");
        assert!(ar.pop_last_cursor());
        assert_eq!(ar.session.cursors.selections.len(), 2);

        let mut p = WebEditorIsland::open_text("p.txt", "one two\nthree   four\n\nfive\nsix\n");
        assert!(p.unwrap_paragraph()?);
        assert_eq!(p.text(), "one two three four\n\nfive six\n");

        let mut len = WebEditorIsland::open_text("l.txt", "bb\na\nccc\naa\n");
        len.sort_lines(LinePermuteOp::SortLength)?;
        assert_eq!(len.text(), "a\naa\nbb\nccc\n");

        let mut trim = WebEditorIsland::open_text("t.txt", "  alpha\n\tbeta\ngamma\n");
        assert_eq!(trim.trim_leading_whitespace()?, 2);
        assert_eq!(trim.text(), "alpha\nbeta\ngamma\n");
        Ok(())
    }

    #[test]
    fn wave5u_web_editor_island_shuffle_word_brackets_and_codecs() -> Result<(), WebError> {
        let mut sh = WebEditorIsland::open_text("s.txt", "alpha\nbeta\ngamma\ndelta\n");
        sh.sort_lines(LinePermuteOp::Shuffle)?;
        assert_ne!(sh.text(), "alpha\nbeta\ngamma\ndelta\n");

        let mut ed = WebEditorIsland::open_text("w.txt", "foo (hello_world) bar");
        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(8)));
        assert!(ed.expand_selection_to_word()?);
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(5), CharOffset(16))
        );
        assert!(ed.transform_text_codec(TextCodecOp::Base64Encode)?);
        assert!(ed.text().contains("aGVsbG9fd29ybGQ="));
        assert!(ed.transform_text_codec(TextCodecOp::Base64Decode)?);
        assert_eq!(ed.text(), "foo (hello_world) bar");
        assert!(ed.expand_selection_to_brackets()?);
        Ok(())
    }

    #[test]
    fn wave5v_web_editor_island_cases_json_bookmarks_and_word_count() -> Result<(), WebError> {
        let mut ed = WebEditorIsland::open_text("w.txt", "httpServer");
        ed.select_all();
        ed.transform_case(CaseTransform::ScreamingSnake)?;
        assert_eq!(ed.text(), "HTTP_SERVER");
        ed.select_all();
        ed.transform_case(CaseTransform::Dot)?;
        assert_eq!(ed.text(), "http.server");
        let stats = ed.word_count()?;
        assert_eq!(stats.words, 1);
        assert!(ed.clear_bookmarks() == 0);

        let mut j = WebEditorIsland::open_text("j.txt", "a\"b\n");
        j.select_all();
        assert!(j.transform_text_codec(TextCodecOp::JsonEscape)?);
        assert_eq!(j.text(), "a\\\"b\\n");
        j.select_all();
        assert!(j.transform_text_codec(TextCodecOp::JsonUnescape)?);
        assert_eq!(j.text(), "a\"b\n");
        Ok(())
    }

    #[test]
    fn wave5w_web_editor_island_rot13_hex_reverse_dups_quotes_whitespace_and_bookmarks()
    -> Result<(), WebError> {
        let mut ed = WebEditorIsland::open_text("r.txt", "Hello");
        ed.select_all();
        assert!(ed.transform_text_codec(TextCodecOp::Rot13)?);
        assert_eq!(ed.text(), "Uryyb");
        ed.select_all();
        assert!(ed.transform_text_codec(TextCodecOp::HexEncode)?);
        ed.select_all();
        assert!(ed.transform_text_codec(TextCodecOp::HexDecode)?);
        assert_eq!(ed.text(), "Uryyb");
        ed.select_all();
        assert!(ed.transform_text_codec(TextCodecOp::ReverseChars)?);
        assert_eq!(ed.text(), "byyrU");

        let mut u = WebEditorIsland::open_text("u.txt", "Foo\nbar\nfoo\nbaz\n");
        u.sort_lines(LinePermuteOp::UniqueIgnoreCase)?;
        assert_eq!(u.text(), "Foo\nbar\nbaz\n");

        let mut q = WebEditorIsland::open_text("q.txt", "let s = \"hi\";");
        q.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(10)));
        assert!(q.cycle_quotes()?);
        assert_eq!(q.text(), "let s = 'hi';");

        let mut w = WebEditorIsland::open_text("w.txt", "  a   \tb\n");
        assert!(w.collapse_whitespace()?);
        assert_eq!(w.text(), "  a b\n");

        let mut bm = WebEditorIsland::open_text("b.txt", "l0\nl1\nl2\nl3");
        if let Some(r) = bm.session.buffer.line_byte_range(1) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        if let Some(r) = bm.session.buffer.line_byte_range(3) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.invert_bookmarks(), 2);
        assert_eq!(bm.delete_bookmarked_lines()?, 2);
        assert_eq!(bm.text(), "l1\nl3");
        Ok(())
    }

    #[test]
    fn wave5x_web_editor_island_cases_sorts_unwrap_toggle_selections_and_unbookmarked()
    -> Result<(), WebError> {
        let mut c = WebEditorIsland::open_text("c.txt", "myCool_name");
        c.select_all();
        c.transform_case(CaseTransform::Path)?;
        assert_eq!(c.text(), "my/cool/name");
        c.select_all();
        c.transform_case(CaseTransform::Sentence)?;
        assert_eq!(c.text(), "My cool name");
        c.select_all();
        c.transform_case(CaseTransform::Train)?;
        assert_eq!(c.text(), "My-Cool-Name");

        let mut l = WebEditorIsland::open_text("l.txt", "a\nbbb\ncc\n");
        l.sort_lines(LinePermuteOp::SortLengthDesc)?;
        assert_eq!(l.text(), "bbb\ncc\na\n");

        let mut n = WebEditorIsland::open_text("n.txt", "10 x\nalpha\n-2 y\n3 z\n");
        n.sort_lines(LinePermuteOp::SortNumeric)?;
        assert_eq!(n.text(), "-2 y\n3 z\n10 x\nalpha\n");

        let mut a = WebEditorIsland::open_text("a.txt", "a\na\nb\na\na\n");
        a.sort_lines(LinePermuteOp::UniqueAdjacent)?;
        assert_eq!(a.text(), "a\nb\na\n");

        let mut w = WebEditorIsland::open_text("w.txt", "(hello)");
        w.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        assert_eq!(w.unwrap_delimiters()?, 1);
        assert_eq!(w.text(), "hello");

        let mut t = WebEditorIsland::open_text("t.txt", "enabled");
        assert_eq!(t.toggle_word()?, 1);
        assert_eq!(t.text(), "disabled");

        let mut s = WebEditorIsland::open_text("s.txt", "cherry a bb");
        s.session.cursors = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(6),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(7),
                    head: CharOffset(8),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(9),
                    head: CharOffset(11),
                    preferred_col: None,
                },
            ],
        };
        assert_eq!(s.sort_selections(false)?, 3);
        assert_eq!(s.text(), "a bb cherry");
        assert_eq!(s.sort_selections(true)?, 2);
        assert_eq!(s.text(), "cherry bb a");

        let mut bm = WebEditorIsland::open_text("b.txt", "l0\nl1\nl2\nl3");
        assert_eq!(bm.delete_unbookmarked_lines()?, 0);
        if let Some(r) = bm.session.buffer.line_byte_range(0) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        if let Some(r) = bm.session.buffer.line_byte_range(2) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.delete_unbookmarked_lines()?, 2);
        assert_eq!(bm.text(), "l0\nl2");
        Ok(())
    }

    #[test]
    fn wave5y_web_editor_island_json_unicode_ansi_lines_suffix_align_and_copy_bookmarks()
    -> Result<(), WebError> {
        let mut j = WebEditorIsland::open_text("j.json", "{\"b\":1,\"a\":2}");
        assert!(j.transform_text_codec(TextCodecOp::JsonSortKeys)?);
        assert_eq!(j.text(), "{\n  \"a\": 2,\n  \"b\": 1\n}");
        assert!(j.transform_text_codec(TextCodecOp::JsonMinify)?);
        assert_eq!(j.text(), "{\"a\":2,\"b\":1}");
        assert!(j.transform_text_codec(TextCodecOp::JsonPretty)?);
        assert!(j.text().contains("\n  \"a\": 2"));

        let mut u = WebEditorIsland::open_text("u.txt", "caf\u{00E9}");
        u.select_all();
        assert!(u.transform_text_codec(TextCodecOp::UnicodeEscape)?);
        assert_eq!(u.text(), "caf\\u00E9");
        u.select_all();
        assert!(u.transform_text_codec(TextCodecOp::UnicodeUnescape)?);
        assert_eq!(u.text(), "caf\u{00E9}");

        let mut a = WebEditorIsland::open_text("a.txt", "\x1b[32mok\x1b[0m");
        assert!(a.transform_text_codec(TextCodecOp::StripAnsi)?);
        assert_eq!(a.text(), "ok");

        let mut l = WebEditorIsland::open_text("l.txt", "  alpha  \n  100px  \n");
        l.sort_lines(LinePermuteOp::TrimLines)?;
        assert_eq!(l.text(), "alpha\n100px\n");
        l.sort_lines(LinePermuteOp::NumberLines)?;
        assert_eq!(l.text(), "1. alpha\n2. 100px\n");
        l.sort_lines(LinePermuteOp::StripLineNumbers)?;
        assert_eq!(l.text(), "alpha\n100px\n");

        let mut s = WebEditorIsland::open_text("s.txt", "a = 1\nlong_key = 2\n");
        assert_eq!(s.align_on_delimiter('=')?, 1);
        assert_eq!(s.text(), "a        = 1\nlong_key = 2\n");
        s.select_all();
        assert_eq!(s.toggle_line_suffix(';')?, 2);
        assert_eq!(s.text(), "a        = 1;\nlong_key = 2;\n");

        let mut bm = WebEditorIsland::open_text("b.txt", "l0\nl1\nl2\n");
        if let Some(r) = bm.session.buffer.line_byte_range(0) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        if let Some(r) = bm.session.buffer.line_byte_range(2) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.copy_bookmarked_lines()?, "l0\nl2");
        Ok(())
    }

    #[test]
    fn wave5z_web_editor_island_quote_join_split_codecs_selections_brackets_and_cut_bookmarks()
    -> Result<(), WebError> {
        let mut l = WebEditorIsland::open_text("l.txt", "alpha\nbeta\n");
        l.sort_lines(LinePermuteOp::QuoteLinesDouble)?;
        assert_eq!(l.text(), "\"alpha\"\n\"beta\"\n");
        l.sort_lines(LinePermuteOp::JoinLinesComma)?;
        assert_eq!(l.text(), "\"alpha\", \"beta\"\n");
        l.sort_lines(LinePermuteOp::SplitOnComma)?;
        assert_eq!(l.text(), "\"alpha\"\n\"beta\"\n");

        let mut s = WebEditorIsland::open_text("s.txt", "Hello, World!");
        s.select_all();
        assert!(s.transform_text_codec(TextCodecOp::Slugify)?);
        assert_eq!(s.text(), "hello-world");
        s.select_all();
        assert!(s.transform_text_codec(TextCodecOp::Blake3Hex)?);
        assert_eq!(s.text().len(), 64);

        let mut sel = WebEditorIsland::open_text("sel.txt", " x  y  x ");
        sel.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(3),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(3),
                head: srx_editor::CharOffset(6),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(9),
                preferred_col: None,
            },
        ];
        assert_eq!(sel.trim_selections()?, 3);
        assert_eq!(sel.unique_selections()?, 1);
        assert_eq!(sel.session.cursors.selections.len(), 2);

        let mut br = WebEditorIsland::open_text("br.txt", "(x)");
        br.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(1),
            head: srx_editor::CharOffset(2),
            preferred_col: None,
        }];
        assert!(br.cycle_brackets()?);
        assert_eq!(br.text(), "[x]");

        let mut bm = WebEditorIsland::open_text("bm.txt", "l0\nl1\nl2\n");
        if let Some(r) = bm.session.buffer.line_byte_range(1) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.cut_bookmarked_lines()?, "l1");
        assert_eq!(bm.text(), "l0\nl2\n");

        let mut sec =
            WebEditorIsland::open_text("sec.txt", "sk-1234567890abcdefghijklmnop\nkeep\n");
        if let Some(r) = sec.session.buffer.line_byte_range(0) {
            let _ = sec.session.bookmarks.toggle(r.start);
        }
        assert!(sec.cut_bookmarked_lines().is_err());
        assert!(sec.text().contains("sk-1234567890"));
        Ok(())
    }

    #[test]
    fn wave6a_web_editor_island_unquote_split_markdown_codecs_drop_rotate_and_wrap()
    -> Result<(), WebError> {
        let mut q = WebEditorIsland::open_text("q.txt", "\"a\\\"b\"\n'c'\n");
        q.sort_lines(LinePermuteOp::UnquoteLines)?;
        assert_eq!(q.text(), "a\"b\nc\n");

        let mut ws = WebEditorIsland::open_text("ws.txt", "x  y\tz\n");
        ws.sort_lines(LinePermuteOp::SplitOnWhitespace)?;
        assert_eq!(ws.text(), "x\ny\nz\n");

        let mut md = WebEditorIsland::open_text("md.txt", "one\ntwo\n");
        md.sort_lines(LinePermuteOp::ToggleBulletList)?;
        assert_eq!(md.text(), "- one\n- two\n");
        md.sort_lines(LinePermuteOp::ToggleTodoCheckbox)?;
        assert_eq!(md.text(), "- [ ] one\n- [ ] two\n");
        md.sort_lines(LinePermuteOp::ToggleTodoCheckbox)?;
        assert_eq!(md.text(), "- [x] one\n- [x] two\n");

        let mut sh = WebEditorIsland::open_text("sh.txt", "it's ok");
        sh.select_all();
        assert!(sh.transform_text_codec(TextCodecOp::ShellQuote)?);
        assert_eq!(sh.text(), "'it'\\''s ok'");

        let mut qs = WebEditorIsland::open_text("qs.txt", "?b=2&a=hi");
        assert!(qs.transform_text_codec(TextCodecOp::QueryStringToJson)?);
        assert!(qs.transform_text_codec(TextCodecOp::JsonToQueryString)?);
        assert_eq!(qs.text(), "a=hi&b=2");

        let mut r = WebEditorIsland::open_text("r.txt", "one two three");
        r.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(0),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(3),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(4),
                head: srx_editor::CharOffset(7),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(8),
                head: srx_editor::CharOffset(13),
                preferred_col: None,
            },
        ];
        assert_eq!(r.drop_empty_selections(), 1);
        assert_eq!(r.rotate_selections(true)?, 3);
        assert_eq!(r.text(), "three one two");
        assert_eq!(r.rotate_selections(false)?, 3);
        assert_eq!(r.text(), "one two three");

        let mut w = WebEditorIsland::open_text("w.txt", "foo");
        assert_eq!(w.wrap_selections('{', '}')?, 1);
        assert_eq!(w.text(), "{foo}");
        Ok(())
    }

    #[test]
    fn wave6b_web_editor_island_sorts_backtick_join_radix_ascii_csv_and_cursor_bounds()
    -> Result<(), WebError> {
        let mut s1 = WebEditorIsland::open_text("s1.txt", "b\nA\nc\n");
        s1.sort_lines(LinePermuteOp::SortDescIgnoreCase)?;
        assert_eq!(s1.text(), "c\nb\nA\n");

        let mut s2 = WebEditorIsland::open_text("s2.txt", "item2\nitem100\nitem10\n");
        s2.sort_lines(LinePermuteOp::SortNaturalDesc)?;
        assert_eq!(s2.text(), "item100\nitem10\nitem2\n");

        let mut bt = WebEditorIsland::open_text("bt.txt", "a\nb\n");
        bt.sort_lines(LinePermuteOp::QuoteLinesBacktick)?;
        assert_eq!(bt.text(), "`a`\n`b`\n");

        let mut js = WebEditorIsland::open_text("js.txt", " one\n\n two \n");
        js.sort_lines(LinePermuteOp::JoinLinesSpace)?;
        assert_eq!(js.text(), "one two\n");

        let mut num = WebEditorIsland::open_text("n.txt", "255");
        num.select_all();
        assert!(num.transform_text_codec(TextCodecOp::DecToHex)?);
        assert_eq!(num.text(), "0xff");
        num.select_all();
        assert!(num.transform_text_codec(TextCodecOp::HexToDec)?);
        assert_eq!(num.text(), "255");

        let mut af = WebEditorIsland::open_text("af.txt", "caf\u{00E9}");
        assert!(af.transform_text_codec(TextCodecOp::AsciiFold)?);
        assert_eq!(af.text(), "cafe");

        let mut c = WebEditorIsland::open_text("c.txt", "hello world");
        c.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(11),
                preferred_col: None,
            },
        ];
        assert_eq!(c.shrink_selections(), 2);
        assert_eq!(c.expand_selections(), 2);
        assert!(c.keep_first_cursor());
        assert_eq!(
            c.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(0), srx_editor::CharOffset(5))
        );
        Ok(())
    }

    #[test]
    fn wave6c_web_editor_island_sorts_unique_tab_csv_oct_sql_punct_and_line_select_dup()
    -> Result<(), WebError> {
        let mut s1 = WebEditorIsland::open_text("s1.txt", "2 a\n10 b\n1 c\n");
        s1.sort_lines(LinePermuteOp::SortNumericDesc)?;
        assert_eq!(s1.text(), "10 b\n2 a\n1 c\n");

        let mut uq = WebEditorIsland::open_text("uq.txt", "a\nb\na\nc\n");
        uq.sort_lines(LinePermuteOp::KeepUniqueOnly)?;
        assert_eq!(uq.text(), "b\nc\n");

        let mut jt = WebEditorIsland::open_text("jt.txt", " one\n\n two \n");
        jt.sort_lines(LinePermuteOp::JoinLinesTab)?;
        assert_eq!(jt.text(), "one\ttwo\n");

        let mut o = WebEditorIsland::open_text("o.txt", "64");
        o.select_all();
        assert!(o.transform_text_codec(TextCodecOp::DecToOct)?);
        assert_eq!(o.text(), "0o100");
        o.select_all();
        assert!(o.transform_text_codec(TextCodecOp::OctToDec)?);
        assert_eq!(o.text(), "64");

        let mut ln = WebEditorIsland::open_text("ln.txt", "  hi  ");
        assert!(ln.select_line_contents()?);
        assert!(ln.select_to_line_boundary(false)?);
        assert!(ln.select_to_line_boundary(true)?);
        assert_eq!(ln.duplicate_selections()?, 1);
        assert_eq!(ln.text(), "  hi  hi  ");
        Ok(())
    }

    #[test]
    fn wave6d_web_editor_island_word_desc_semicolon_blockquote_xml_digits_md_and_doc_edge_cursors()
    -> Result<(), WebError> {
        let mut wd = WebEditorIsland::open_text("wd.txt", "a\none two three\nx y\np q\n");
        wd.sort_lines(LinePermuteOp::SortByWordCountDesc)?;
        assert_eq!(wd.text(), "one two three\nx y\np q\na\n");

        let mut sc = WebEditorIsland::open_text("sc.txt", "a; b; ; c\n");
        sc.sort_lines(LinePermuteOp::SplitOnSemicolon)?;
        assert_eq!(sc.text(), "a\nb\nc\n");
        sc.sort_lines(LinePermuteOp::JoinLinesSemicolon)?;
        assert_eq!(sc.text(), "a; b; c\n");

        let mut bq = WebEditorIsland::open_text("bq.txt", "  alpha\n\n  beta\n");
        bq.sort_lines(LinePermuteOp::ToggleBlockquote)?;
        assert_eq!(bq.text(), "  > alpha\n\n  > beta\n");
        bq.sort_lines(LinePermuteOp::ToggleBlockquote)?;
        assert_eq!(bq.text(), "  alpha\n\n  beta\n");

        let mut x = WebEditorIsland::open_text("x.txt", "<a b=\"1\" c='2'>&</a>");
        x.select_all();
        assert!(x.transform_text_codec(TextCodecOp::XmlEscape)?);
        assert_eq!(
            x.text(),
            "&lt;a b=&quot;1&quot; c=&apos;2&apos;&gt;&amp;&lt;/a&gt;"
        );
        x.select_all();
        assert!(x.transform_text_codec(TextCodecOp::XmlUnescape)?);
        assert_eq!(x.text(), "<a b=\"1\" c='2'>&</a>");

        let mut dg = WebEditorIsland::open_text("dg.txt", "ab12cd34");
        assert!(dg.transform_text_codec(TextCodecOp::StripDigits)?);
        assert_eq!(dg.text(), "abcd");

        let mut kd = WebEditorIsland::open_text("kd.txt", "ab12cd34");
        assert!(kd.transform_text_codec(TextCodecOp::KeepDigitsOnly)?);
        assert_eq!(kd.text(), "1234");

        let mut rw = WebEditorIsland::open_text("rw.txt", "one two three\nfour five");
        assert!(rw.transform_text_codec(TextCodecOp::ReverseWords)?);
        assert_eq!(rw.text(), "three two one\nfive four");

        let mut md = WebEditorIsland::open_text(
            "md.txt",
            "## **Bold** *it* `code` [link](https://example.com) snake_case",
        );
        assert!(md.transform_text_codec(TextCodecOp::StripMarkdown)?);
        assert_eq!(md.text(), "Bold it code link snake_case");

        let mut cur = WebEditorIsland::open_text("cur.txt", "hello world");
        cur.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(3),
            head: srx_editor::CharOffset(6),
            preferred_col: None,
        }];
        assert!(cur.select_to_doc_boundary(false)?);
        assert_eq!(
            cur.session.cursors.selections[0].head,
            srx_editor::CharOffset(0)
        );
        assert!(cur.select_to_doc_boundary(true)?);
        assert_eq!(
            cur.session.cursors.selections[0].head,
            srx_editor::CharOffset(11)
        );
        assert!(cur.collapse_selections_to_edge(false));
        assert_eq!(
            cur.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(3), srx_editor::CharOffset(3))
        );
        assert!(cur.select_to_doc_boundary(true)?);
        assert!(cur.collapse_selections_to_edge(true));
        assert_eq!(
            cur.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(11), srx_editor::CharOffset(11))
        );
        Ok(())
    }

    #[test]
    fn wave6e_web_editor_island_pipe_last_word_trim_edge_c_rot47_ascii_spaces_rev_wrap_drop()
    -> Result<(), WebError> {
        let mut p = WebEditorIsland::open_text("p.txt", "a | b | | c\n");
        p.sort_lines(LinePermuteOp::SplitOnPipe)?;
        assert_eq!(p.text(), "a\nb\nc\n");
        p.sort_lines(LinePermuteOp::JoinLinesPipe)?;
        assert_eq!(p.text(), "a | b | c\n");

        let mut lw = WebEditorIsland::open_text("lw.txt", "z Beta\na alpha\nm Gamma\n");
        lw.sort_lines(LinePermuteOp::SortByLastWord)?;
        assert_eq!(lw.text(), "a alpha\nz Beta\nm Gamma\n");

        let mut te = WebEditorIsland::open_text("te.txt", "\n  \none\n\ntwo\n  \n");
        te.sort_lines(LinePermuteOp::TrimEmptyEdgeLines)?;
        assert_eq!(te.text(), "one\n\ntwo\n");

        let mut cs = WebEditorIsland::open_text("cs.txt", "a\"b\nc");
        cs.select_all();
        assert!(cs.transform_text_codec(TextCodecOp::CStringEscape)?);
        assert_eq!(cs.text(), "a\\\"b\\nc");
        cs.select_all();
        assert!(cs.transform_text_codec(TextCodecOp::CStringUnescape)?);
        assert_eq!(cs.text(), "a\"b\nc");

        let mut r = WebEditorIsland::open_text("r.txt", "Hello, 123!");
        r.select_all();
        assert!(r.transform_text_codec(TextCodecOp::Rot47)?);
        assert_ne!(r.text(), "Hello, 123!");
        r.select_all();
        assert!(r.transform_text_codec(TextCodecOp::Rot47)?);
        assert_eq!(r.text(), "Hello, 123!");

        let mut na = WebEditorIsland::open_text("na.txt", "café résumé!");
        assert!(na.transform_text_codec(TextCodecOp::StripNonAscii)?);
        assert_eq!(na.text(), "caf rsum!");

        let mut sp = WebEditorIsland::open_text("sp.txt", "a   \t b\nc\t\td");
        assert!(sp.transform_text_codec(TextCodecOp::CollapseSpaces)?);
        assert_eq!(sp.text(), "a b\nc d");

        let mut rc = WebEditorIsland::open_text("rc.txt", "abc\n123");
        assert!(rc.transform_text_codec(TextCodecOp::ReverseCharsPerLine)?);
        assert_eq!(rc.text(), "cba\n321");

        let mut w = WebEditorIsland::open_text("w.txt", "hi");
        w.select_all();
        assert_eq!(w.wrap_selections('"', '"')?, 1);
        assert_eq!(w.text(), "\"hi\"");
        w.select_all();
        assert_eq!(w.wrap_selections('\'', '\'')?, 1);
        assert_eq!(w.text(), "'\"hi\"'");
        w.select_all();
        assert_eq!(w.wrap_selections('<', '>')?, 1);
        assert_eq!(w.text(), "<'\"hi\"'>");

        let mut dc = WebEditorIsland::open_text("dc.txt", "ab cd");
        dc.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(2),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(3),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
        ];
        assert!(dc.drop_first_cursor());
        assert_eq!(dc.session.cursors.selections.len(), 1);
        assert_eq!(
            dc.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(3), srx_editor::CharOffset(5))
        );
        Ok(())
    }

    #[test]
    fn wave6f_web_editor_island_last_word_desc_tab_numbered_ext_radix_filter_sort_words_align_alt()
    -> Result<(), WebError> {
        let mut lwd = WebEditorIsland::open_text("lwd.txt", "z Beta\na alpha\nm Gamma\n");
        lwd.sort_lines(LinePermuteOp::SortByLastWordDesc)?;
        assert_eq!(lwd.text(), "m Gamma\nz Beta\na alpha\n");

        let mut tb = WebEditorIsland::open_text("tb.txt", "a\t b\t\tc\n");
        tb.sort_lines(LinePermuteOp::SplitOnTab)?;
        assert_eq!(tb.text(), "a\nb\nc\n");

        let mut nl = WebEditorIsland::open_text("nl.txt", "  alpha\n\n  beta\n");
        nl.sort_lines(LinePermuteOp::ToggleNumberedList)?;
        assert_eq!(nl.text(), "  1. alpha\n\n  2. beta\n");
        nl.sort_lines(LinePermuteOp::ToggleNumberedList)?;
        assert_eq!(nl.text(), "  alpha\n\n  beta\n");

        let mut ex = WebEditorIsland::open_text(
            "ex.txt",
            "Makefile\nsrc/main.rs\nweb/app.css\nCargo.toml\n",
        );
        ex.sort_lines(LinePermuteOp::SortByExtension)?;
        assert_eq!(
            ex.text(),
            "web/app.css\nsrc/main.rs\nCargo.toml\nMakefile\n"
        );

        let mut hx = WebEditorIsland::open_text("hx.txt", "0x0a");
        hx.select_all();
        assert!(hx.transform_text_codec(TextCodecOp::HexToBin)?);
        assert_eq!(hx.text(), "0b1010");
        hx.select_all();
        assert!(hx.transform_text_codec(TextCodecOp::BinToHex)?);
        assert_eq!(hx.text(), "0xa");

        let mut cc = WebEditorIsland::open_text("cc.txt", "a\0b\x07c\te\n");
        assert!(cc.transform_text_codec(TextCodecOp::StripControlChars)?);
        assert_eq!(cc.text(), "abc\te\n");

        let mut kl = WebEditorIsland::open_text("kl.txt", "a1-b2! c");
        assert!(kl.transform_text_codec(TextCodecOp::KeepLettersOnly)?);
        assert_eq!(kl.text(), "abc");

        let mut ka = WebEditorIsland::open_text("ka.txt", "a1-b2! c");
        assert!(ka.transform_text_codec(TextCodecOp::KeepAlphanumeric)?);
        assert_eq!(ka.text(), "a1b2c");

        let mut sw = WebEditorIsland::open_text("sw.txt", "pear Apple banana\n2 1");
        assert!(sw.transform_text_codec(TextCodecOp::SortWordsPerLine)?);
        assert_eq!(sw.text(), "Apple banana pear\n1 2");

        let mut ap = WebEditorIsland::open_text("ap.txt", "a | 1\nlong | 2\n");
        ap.select_all();
        assert_eq!(ap.align_on_delimiter('|')?, 1);
        assert_eq!(ap.text(), "a    | 1\nlong | 2\n");

        let mut ac = WebEditorIsland::open_text("ac.txt", "a, 1\nlong, 2\n");
        ac.select_all();
        assert_eq!(ac.align_on_delimiter(',')?, 1);
        assert_eq!(ac.text(), "a   , 1\nlong, 2\n");

        let mut mc = WebEditorIsland::open_text("mc.txt", "aa bb cc dd");
        mc.session.cursors.selections = (0..4)
            .map(|i| srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(i * 3),
                head: srx_editor::CharOffset(i * 3 + 2),
                preferred_col: None,
            })
            .collect();
        assert_eq!(mc.keep_alternating_cursors(false), 2);
        assert_eq!(mc.session.cursors.selections.len(), 2);
        assert_eq!(mc.keep_alternating_cursors(true), 1);
        assert_eq!(mc.session.cursors.selections.len(), 1);
        assert_eq!(
            mc.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(6), srx_editor::CharOffset(8))
        );
        Ok(())
    }

    #[test]
    fn wave6g_web_ext_desc_colon_double_space_radix_words_split_and_suffixes()
    -> Result<(), WebError> {
        let mut ex = WebEditorIsland::open_text("exd.txt", "a.md\nMakefile\nb.rs\nc.js\n");
        ex.sort_lines(LinePermuteOp::SortByExtensionDesc)?;
        assert_eq!(ex.text(), "b.rs\na.md\nc.js\nMakefile\n");

        let mut col = WebEditorIsland::open_text("col.txt", "alpha: beta : gamma\n");
        col.sort_lines(LinePermuteOp::SplitOnColon)?;
        assert_eq!(col.text(), "alpha\nbeta\ngamma\n");
        col.sort_lines(LinePermuteOp::JoinLinesColon)?;
        assert_eq!(col.text(), "alpha: beta: gamma\n");

        let mut ds = WebEditorIsland::open_text("ds.txt", "a\nb\nc\n");
        ds.sort_lines(LinePermuteOp::DoubleSpaceLines)?;
        assert_eq!(ds.text(), "a\n\nb\n\nc\n");

        let mut rad = WebEditorIsland::open_text("rad.txt", "0o12");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(TextCodecOp::OctToHex)?);
        assert_eq!(rad.text(), "0xa");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(TextCodecOp::HexToOct)?);
        assert_eq!(rad.text(), "0o12");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(TextCodecOp::OctToBin)?);
        assert_eq!(rad.text(), "0b1010");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(TextCodecOp::BinToOct)?);
        assert_eq!(rad.text(), "0o12");

        let mut uw = WebEditorIsland::open_text("uw.txt", "a b a c b\nx y x");
        assert!(uw.transform_text_codec(TextCodecOp::UniqueWordsPerLine)?);
        assert_eq!(uw.text(), "a b c\nx y");

        let mut swd = WebEditorIsland::open_text("swd.txt", "pear Apple banana\n1 2");
        assert!(swd.transform_text_codec(TextCodecOp::SortWordsPerLineDesc)?);
        assert_eq!(swd.text(), "pear banana Apple\n2 1");

        let mut ws = WebEditorIsland::open_text("ws.txt", "foo, bar_baz  qux\n");
        ws.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: ws.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(ws.split_selections_into_words()?);
        assert_eq!(ws.session.cursors.selections.len(), 3);

        let mut cs = WebEditorIsland::open_text("cs.txt", "abc");
        cs.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: cs.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(cs.split_selections_into_chars()?);
        assert_eq!(cs.session.cursors.selections.len(), 3);

        let mut suf = WebEditorIsland::open_text("suf.txt", "one\ntwo\n");
        suf.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: suf.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert_eq!(suf.toggle_line_suffix(':')?, 2);
        assert_eq!(suf.text(), "one:\ntwo:\n");
        suf.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: suf.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert_eq!(suf.toggle_line_suffix('.')?, 2);
        assert_eq!(suf.text(), "one:.\ntwo:.\n");
        Ok(())
    }

    #[test]
    fn web_sublime_wave7c_live_find_all_goto_and_status_bar() -> Result<(), WebError> {
        let mut ed =
            WebEditorIsland::open_text("src/app.rs", "fn alpha() {}\nlet x = alpha;\n// Alpha\n");
        assert_eq!(ed.set_find_query("alpha"), 3);
        let st = ed.status_bar();
        assert_eq!(st.find_matches, 3);
        assert_eq!(st.find_active_index, Some(1));
        assert_eq!(st.line, 1);
        assert_eq!(st.eol_label, "LF");
        assert_eq!(st.line_count, 4);

        ed.find_case_sensitive = true;
        assert_eq!(ed.find_matches().len(), 2);
        assert_eq!(ed.find_next(), Some((2, 2)));
        assert_eq!(ed.find_prev(), Some((1, 2)));

        ed.find_case_sensitive = false;
        assert_eq!(ed.select_all_find_matches()?, 3);
        assert_eq!(ed.status_bar().cursors, 3);
        assert!(!ed.find_open);

        assert_eq!(ed.goto_line(3), 3);
        assert_eq!(ed.status_bar().line, 3);
        assert_eq!(ed.goto_line(999), 4);
        assert_eq!(ed.status_bar().line, 4);

        ed.open_find();
        assert!(ed.find_open);
        ed.close_find();
        assert!(!ed.find_open);
        assert!(ed.find_query.is_empty());
        Ok(())
    }
}
