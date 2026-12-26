//! `wasm32`-clean client runtime, direct `web-sys` WebGPU `GlyphGrid`, `Canvas2D` fallback,
//! and endpoint security policy (`FF-106`, `specs/surfaces.md`).
//!
//! Contains zero `std::time::{Instant, SystemTime}`, zero `wgpu`/`naga`/`vello`/`tree-sitter`,
//! zero `ServiceWorker`, and zero persistent browser storage tokens.

pub use crate::csp::{FORBIDDEN_WASM_RUNTIME_TOKENS, validate_bundle_hygiene, validate_relay_url};
use crate::error::WebError;
use srx_editor::{
    ByteOffset, CompoundGotoQuery, CursorSelection, EditorSession, FindError,
    MAX_MULTI_CURSOR_LIMIT, MAX_REPLACE_EXPANDED_COMPACT_BYTES, MAX_UNDO_BYTES, MultiCursorState,
    RopeBuffer, TextBuffer, TextEdit, build_regex_replace_edits, find_regex_in_buffer,
};
use srx_kit::{
    BreakpointClass, DEFAULT_REFRESH_MHZ, DpadDir, EffectIntent, FidelityProfile, GpuAdapterKind,
    HostCapabilitySnapshot, MorphPolicyEngine, MorphSliderState, PowerSource, ProbeHealth,
    ProbeHealthMap, RemoteKind, SurfaceError, ThermalLevel, TierRange, TvFocusProfile,
    WebGpuFailoverState, WebRenderBackend,
};
use srx_proto::{CharOffset, EgressTier};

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
        }
    }

    pub const fn cols(&self) -> u16 {
        self.cols
    }

    pub const fn rows(&self) -> u16 {
        self.rows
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

    if !loopback {
        let normalized = validate_relay_url(url, egress)?;
        let rest = normalized
            .strip_prefix("https://")
            .or_else(|| normalized.strip_prefix("wss://"))
            .or_else(|| normalized.strip_prefix("ws://"))
            .unwrap_or("");
        let path_and_query = rest.get(authority.len()..).unwrap_or("");
        let path = path_and_query.split(['?', '#']).next().unwrap_or("");
        if path.split('/').any(|seg| seg == "..") {
            return Err(WebError::RelayConnectBlocked(format!(
                "Endpoint '{normalized}' contains forbidden '..' path traversal."
            )));
        }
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

/// Headless `wasm32`-clean editor island mounted on `/editor` with zero browser storage (`FF-185`).
#[derive(Debug, Clone)]
pub struct WebEditorIsland {
    pub rel_path: String,
    pub session: EditorSession,
    pub dirty: bool,
    pub distraction_free: bool,
    edit_ts_seq: u64,
}

impl WebEditorIsland {
    /// Opens UTF-8 `text` inside the ephemeral in-memory web editor island.
    pub fn open_text(rel_path: impl Into<String>, text: &str) -> Self {
        let buffer = RopeBuffer::from_str(text);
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

    /// Inserts `text` at the primary caret through `EditorSession`.
    pub fn insert_text(&mut self, text: &str) -> Result<(), WebError> {
        let head = self
            .session
            .cursors
            .selections
            .first()
            .map(|s| s.head)
            .unwrap_or(CharOffset(0));
        let pos = self
            .session
            .buffer
            .char_to_byte(head)
            .unwrap_or_else(|_| self.session.buffer.len_bytes());
        let next_char = CharOffset(head.0.saturating_add(text.chars().count() as u64));
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits(
                "insert",
                vec![TextEdit {
                    range: pos..pos,
                    replacement: text.to_owned(),
                }],
                MultiCursorState::new(CursorSelection::caret(next_char)),
                ts,
                true,
            )
            .map_err(|e| WebError::BadRequest(e.to_string()))?;
        self.dirty = true;
        Ok(())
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
            last_morph_now_ms: 0,
        }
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

        let index_html = include_str!("../index.html");
        assert!(validate_bundle_hygiene(index_html).is_ok());
        assert!(index_html.contains("href=\"/editor\""));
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
}
