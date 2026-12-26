//! Terminal emulator adapter backed by `alacritty_terminal` (`ADR-0005`).
//!
//! Wraps `alacritty_terminal::Term` with Sharbh security invariants:
//! `OSC 52` clipboard read/write requests are hard-dropped, OSC titles are stripped of
//! control characters and length-capped, and pasted text is sanitized by `DropPasteGuard`.

use crate::security::{DropPasteGuard, DropPastePayload};
use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config as TermConfig, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor};
use srx_icons::theme::{AnsiTokens, Rgba8};
use std::sync::{Arc, Mutex};

/// Minimum terminal width aligned with `srxd::pty_mgr`.
pub const MIN_TERM_COLS: usize = 20;
/// Minimum terminal height aligned with `srxd::pty_mgr`.
pub const MIN_TERM_ROWS: usize = 5;
/// Default terminal width in columns.
pub const DEFAULT_TERM_COLS: usize = 120;
/// Default terminal height in rows.
pub const DEFAULT_TERM_ROWS: usize = 28;
/// Maximum allowed terminal width aligned with `srxd::pty_mgr`.
pub const MAX_TERM_COLS: usize = 400;
/// Maximum allowed terminal height aligned with `srxd::pty_mgr`.
pub const MAX_TERM_ROWS: usize = 200;
/// Maximum scrollback history lines retained per terminal pane (`design/workbench.md` Wave 3).
pub const MAX_TERM_SCROLLBACK_LINES: usize = 2_000;
/// Maximum UTF-8 bytes retained for OSC window titles.
pub const MAX_OSC_TITLE_BYTES: usize = 128;
/// Retained for public API compatibility with previous parser constants.
pub const MAX_CSI_PARAM_BYTES: usize = 64;
/// Maximum UTF-8 byte length accepted for a single encoded keystroke.
pub const MAX_KEYSTROKE_BYTES: usize = 256;
/// Maximum bytes buffered inside the OSC pre-sanitizer before dropping the sequence.
const MAX_OSC_RAW_BYTES: usize = 2_048;

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{FEFF}'
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SanState {
    #[default]
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    C1String,
    C1StringEsc,
}

/// Logical ANSI/VT100 terminal color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TerminalColor {
    #[default]
    Default,
    Ansi16(u8),
    Indexed256(u8),
    Rgb(u8, u8, u8),
}

impl TerminalColor {
    /// Resolves this foreground color strictly against a theme's [`AnsiTokens`].
    pub fn to_fg_rgba8(self, ansi: &AnsiTokens) -> Rgba8 {
        match self {
            Self::Default => ansi.terminal_fg,
            Self::Ansi16(idx) => ansi.palette16[usize::from(idx & 0x0f)],
            Self::Indexed256(idx) => indexed256_to_rgba8(idx, ansi),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }

    /// Resolves this background color strictly against a theme's [`AnsiTokens`].
    pub fn to_bg_rgba8_with_ansi(self, ansi: &AnsiTokens) -> Rgba8 {
        match self {
            Self::Default => ansi.terminal_bg,
            Self::Ansi16(idx) => ansi.palette16[usize::from(idx & 0x0f)],
            Self::Indexed256(idx) => indexed256_to_rgba8(idx, ansi),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }

    /// Converts this foreground color using caller-supplied fallback colors.
    pub fn to_rgba8(self, default_fg: Rgba8, _default_bg: Rgba8, dark_surface: bool) -> Rgba8 {
        match self {
            Self::Default => default_fg,
            Self::Ansi16(idx) => fallback_ansi16(idx, dark_surface),
            Self::Indexed256(idx) => indexed256_with_fallback(idx, dark_surface),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }

    /// Converts this background color using caller-supplied fallback colors.
    pub fn to_bg_rgba8(self, default_bg: Rgba8, dark_surface: bool) -> Rgba8 {
        match self {
            Self::Default => default_bg,
            Self::Ansi16(idx) => fallback_ansi16(idx, dark_surface),
            Self::Indexed256(idx) => indexed256_with_fallback(idx, dark_surface),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }
}

fn indexed256_to_rgba8(idx: u8, ansi: &AnsiTokens) -> Rgba8 {
    if idx < 16 {
        return ansi.palette16[usize::from(idx)];
    }
    xterm_cube_or_gray(idx)
}

fn indexed256_with_fallback(idx: u8, dark_surface: bool) -> Rgba8 {
    if idx < 16 {
        return fallback_ansi16(idx, dark_surface);
    }
    xterm_cube_or_gray(idx)
}

fn xterm_cube_or_gray(idx: u8) -> Rgba8 {
    if idx >= 232 {
        let level = 8u8.saturating_add((idx - 232).saturating_mul(10));
        return Rgba8 {
            r: level,
            g: level,
            b: level,
            a: 255,
        };
    }
    let c = idx - 16;
    let r_idx = c / 36;
    let g_idx = (c / 6) % 6;
    let b_idx = c % 6;
    let step = |v: u8| if v == 0 { 0u8 } else { 55u8 + v * 40u8 };
    Rgba8 {
        r: step(r_idx),
        g: step(g_idx),
        b: step(b_idx),
        a: 255,
    }
}

fn fallback_ansi16(idx: u8, dark_surface: bool) -> Rgba8 {
    let spec = if dark_surface {
        srx_icons::theme::spec_for(srx_icons::theme::ThemeId::SharbhDark, false)
    } else {
        srx_icons::theme::spec_for(srx_icons::theme::ThemeId::SharbhLight, false)
    };
    spec.ansi().palette16[usize::from(idx & 0x0f)]
}

fn map_alacritty_color(color: Color, is_fg: bool) -> TerminalColor {
    match color {
        Color::Spec(rgb) => TerminalColor::Rgb(rgb.r, rgb.g, rgb.b),
        Color::Indexed(idx) => TerminalColor::Indexed256(idx),
        Color::Named(named) => match named {
            NamedColor::Black => TerminalColor::Ansi16(0),
            NamedColor::Red => TerminalColor::Ansi16(1),
            NamedColor::Green => TerminalColor::Ansi16(2),
            NamedColor::Yellow => TerminalColor::Ansi16(3),
            NamedColor::Blue => TerminalColor::Ansi16(4),
            NamedColor::Magenta => TerminalColor::Ansi16(5),
            NamedColor::Cyan => TerminalColor::Ansi16(6),
            NamedColor::White => TerminalColor::Ansi16(7),
            NamedColor::BrightBlack => TerminalColor::Ansi16(8),
            NamedColor::BrightRed => TerminalColor::Ansi16(9),
            NamedColor::BrightGreen => TerminalColor::Ansi16(10),
            NamedColor::BrightYellow => TerminalColor::Ansi16(11),
            NamedColor::BrightBlue => TerminalColor::Ansi16(12),
            NamedColor::BrightMagenta => TerminalColor::Ansi16(13),
            NamedColor::BrightCyan => TerminalColor::Ansi16(14),
            NamedColor::BrightWhite => TerminalColor::Ansi16(15),
            NamedColor::Foreground | NamedColor::BrightForeground | NamedColor::Cursor => {
                if is_fg {
                    TerminalColor::Default
                } else {
                    TerminalColor::Ansi16(7)
                }
            }
            NamedColor::Background | NamedColor::DimForeground => TerminalColor::Default,
            NamedColor::DimBlack => TerminalColor::Ansi16(0),
            NamedColor::DimRed => TerminalColor::Ansi16(1),
            NamedColor::DimGreen => TerminalColor::Ansi16(2),
            NamedColor::DimYellow => TerminalColor::Ansi16(3),
            NamedColor::DimBlue => TerminalColor::Ansi16(4),
            NamedColor::DimMagenta => TerminalColor::Ansi16(5),
            NamedColor::DimCyan => TerminalColor::Ansi16(6),
            NamedColor::DimWhite => TerminalColor::Ansi16(7),
        },
    }
}

/// Text attributes applied to a single terminal cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CellStyle {
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
}

/// Coalesced style run for one rendered terminal line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSpan {
    pub text: String,
    /// Authoritative `(byte_len, col_width)` per grid cell from `alacritty_terminal`.
    pub cell_clusters: Vec<(u16, u8)>,
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
    pub is_cursor: bool,
}

impl TerminalSpan {
    /// Returns the total terminal column width of this span.
    #[must_use]
    pub fn total_cols(&self) -> usize {
        self.cell_clusters
            .iter()
            .map(|&(_, w)| usize::from(w))
            .sum()
    }
}

/// Single rendered row containing adjacent style spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalRenderRow {
    pub spans: Vec<TerminalSpan>,
}

#[derive(Clone, Copy)]
struct TermDims {
    cols: usize,
    lines: usize,
}

impl Dimensions for TermDims {
    fn total_lines(&self) -> usize {
        self.lines
    }

    fn screen_lines(&self) -> usize {
        self.lines
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

/// Event listener that sanitizes OSC window titles and hard-drops `OSC 52` clipboard requests.
#[derive(Clone, Default)]
struct TitleListener {
    title: Arc<Mutex<String>>,
}

impl EventListener for TitleListener {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(raw) => {
                let clean: String = raw
                    .chars()
                    .filter(|c| !c.is_control() && !is_bidi_or_invisible(*c))
                    .collect();
                let capped = truncate_utf8(&clean, MAX_OSC_TITLE_BYTES).to_owned();
                if let Ok(mut guard) = self.title.lock() {
                    *guard = capped;
                }
            }
            Event::ResetTitle => {
                if let Ok(mut guard) = self.title.lock() {
                    guard.clear();
                }
            }
            // Hard-drop OSC 52 clipboard read/write and all PTY write-back queries.
            Event::ClipboardStore(_, _)
            | Event::ClipboardLoad(_, _)
            | Event::PtyWrite(_)
            | Event::ColorRequest(_, _)
            | Event::TextAreaSizeRequest(_)
            | Event::MouseCursorDirty
            | Event::CursorBlinkingChange
            | Event::Wakeup
            | Event::Bell
            | Event::Exit
            | Event::ChildExit(_) => {}
        }
    }
}

/// Terminal screen emulator powered by `alacritty_terminal`.
pub struct TerminalScreen {
    cols: usize,
    rows: usize,
    term: Term<TitleListener>,
    processor: Processor,
    listener: TitleListener,
    title_cache: String,
    generation: u64,
    san_state: SanState,
    san_csi_len: usize,
    san_csi_buf: Vec<u8>,
    san_csi_overflow: bool,
    san_osc_buf: Vec<u8>,
    san_osc_poisoned: bool,
}

impl std::fmt::Debug for TerminalScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalScreen")
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .field("generation", &self.generation)
            .field("alt_screen", &self.is_alt_screen())
            .field("scrollback_len", &self.scrollback_len())
            .field("scroll_offset", &self.scroll_offset())
            .finish()
    }
}

impl TerminalScreen {
    /// Creates a new `alacritty_terminal`-backed screen clamped to `srxd` bounds.
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(MIN_TERM_COLS, MAX_TERM_COLS);
        let rows = rows.clamp(MIN_TERM_ROWS, MAX_TERM_ROWS);
        let listener = TitleListener::default();
        let cfg = TermConfig {
            scrolling_history: MAX_TERM_SCROLLBACK_LINES,
            ..TermConfig::default()
        };
        let term = Term::new(cfg, &TermDims { cols, lines: rows }, listener.clone());
        Self {
            cols,
            rows,
            term,
            processor: Processor::new(),
            listener,
            title_cache: String::new(),
            generation: 0,
            san_state: SanState::Ground,
            san_csi_len: 0,
            san_csi_buf: Vec::new(),
            san_csi_overflow: false,
            san_osc_buf: Vec::new(),
            san_osc_poisoned: false,
        }
    }

    /// Returns the active width in columns.
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// Returns the active height in rows.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Returns a monotonic mutation counter useful for render cache keys.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the sanitized OSC window title.
    pub fn title(&self) -> &str {
        &self.title_cache
    }

    /// Returns the current 0-based cursor `(row, col)`.
    pub fn cursor_position(&self) -> (usize, usize) {
        let pt = self.term.grid().cursor.point;
        (pt.line.0.max(0) as usize, pt.column.0)
    }

    /// Returns `true` when the alternate screen buffer (`?1049h`/`?47h`) is active.
    pub fn is_alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    /// Returns `true` when the shell enabled bracketed paste mode (`?2004h`).
    pub fn bracketed_paste_enabled(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    /// Returns the number of retained scrollback history lines.
    pub fn scrollback_len(&self) -> usize {
        self.term.grid().history_size()
    }

    /// Returns the active viewport scroll offset from the live bottom (`0` is live).
    pub fn scroll_offset(&self) -> usize {
        self.term.grid().display_offset()
    }

    /// Scrolls the viewport up into scrollback history.
    pub fn scroll_up(&mut self, lines: usize) {
        let delta = i32::try_from(lines.min(MAX_TERM_SCROLLBACK_LINES)).unwrap_or(i32::MAX);
        self.term.scroll_display(Scroll::Delta(delta));
        self.generation = self.generation.wrapping_add(1);
    }

    /// Scrolls the viewport down toward live output.
    pub fn scroll_down(&mut self, lines: usize) {
        let delta = i32::try_from(lines.min(MAX_TERM_SCROLLBACK_LINES)).unwrap_or(i32::MAX);
        self.term.scroll_display(Scroll::Delta(-delta));
        self.generation = self.generation.wrapping_add(1);
    }

    /// Returns the viewport to the live bottom row.
    pub fn snap_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
        self.generation = self.generation.wrapping_add(1);
    }

    /// Clears the screen and scrollback history while keeping current dimensions.
    pub fn clear(&mut self) {
        let cfg = TermConfig {
            scrolling_history: MAX_TERM_SCROLLBACK_LINES,
            ..TermConfig::default()
        };
        self.term = Term::new(
            cfg,
            &TermDims {
                cols: self.cols,
                lines: self.rows,
            },
            self.listener.clone(),
        );
        self.processor = Processor::new();
        self.san_state = SanState::Ground;
        self.san_csi_len = 0;
        self.san_csi_buf.clear();
        self.san_csi_overflow = false;
        self.san_osc_buf.clear();
        self.san_osc_poisoned = false;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Resizes the terminal grid with line reflow and alternate-screen resizing.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let new_cols = cols.clamp(MIN_TERM_COLS, MAX_TERM_COLS);
        let new_rows = rows.clamp(MIN_TERM_ROWS, MAX_TERM_ROWS);
        if new_cols == self.cols && new_rows == self.rows {
            return;
        }
        self.cols = new_cols;
        self.rows = new_rows;
        self.term.resize(TermDims {
            cols: new_cols,
            lines: new_rows,
        });
        self.generation = self.generation.wrapping_add(1);
    }

    /// Feeds incremental UTF-8 PTY output through stateful security pre-sanitization
    /// into `alacritty_terminal`.
    pub fn feed(&mut self, data: &str) {
        let sanitized = self.sanitize_stream(data);
        if !sanitized.is_empty() {
            self.processor.advance(&mut self.term, &sanitized);
        }
        if let Ok(guard) = self.listener.title.lock()
            && self.title_cache != *guard
        {
            self.title_cache.clone_from(&guard);
        }
        self.generation = self.generation.wrapping_add(1);
    }

    fn sanitize_stream(&mut self, data: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut enc = [0u8; 4];
        for ch in data.chars() {
            if is_bidi_or_invisible(ch) {
                continue;
            }
            match self.san_state {
                SanState::Ground => match ch {
                    '\x1b' => self.san_state = SanState::Esc,
                    '\u{0090}' | '\u{0098}' | '\u{009d}' | '\u{009e}' | '\u{009f}' => {
                        self.san_state = SanState::C1String;
                    }
                    '\u{009b}' => {
                        self.san_csi_buf.clear();
                        self.san_csi_buf.extend_from_slice(b"\x1b[");
                        self.san_csi_len = 0;
                        self.san_csi_overflow = false;
                        self.san_state = SanState::Csi;
                    }
                    _ => out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes()),
                },
                SanState::Esc => match ch {
                    '[' => {
                        self.san_csi_buf.clear();
                        self.san_csi_buf.extend_from_slice(b"\x1b[");
                        self.san_csi_len = 0;
                        self.san_csi_overflow = false;
                        self.san_state = SanState::Csi;
                    }
                    ']' => {
                        self.san_osc_buf.clear();
                        self.san_osc_buf.extend_from_slice(b"\x1b]");
                        self.san_osc_poisoned = false;
                        self.san_state = SanState::Osc;
                    }
                    '\x1b' => {
                        // Stay in Esc for consecutive ESC bytes.
                    }
                    _ => {
                        out.push(b'\x1b');
                        out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                        self.san_state = SanState::Ground;
                    }
                },
                SanState::Csi => match ch {
                    '\x1b' => {
                        self.san_csi_buf.clear();
                        self.san_csi_len = 0;
                        self.san_csi_overflow = false;
                        self.san_state = SanState::Esc;
                    }
                    '\x18' | '\x1a' => {
                        self.san_csi_buf.clear();
                        self.san_csi_len = 0;
                        self.san_csi_overflow = false;
                        self.san_state = SanState::Ground;
                    }
                    '@'..='~' => {
                        if !self.san_csi_overflow {
                            self.san_csi_buf.push(ch as u8);
                            out.extend_from_slice(&self.san_csi_buf);
                        }
                        self.san_csi_buf.clear();
                        self.san_csi_len = 0;
                        self.san_csi_overflow = false;
                        self.san_state = SanState::Ground;
                    }
                    c if (c.is_ascii_graphic() || c == ' ')
                        && !self.san_csi_overflow
                        && self.san_csi_len < MAX_CSI_PARAM_BYTES =>
                    {
                        self.san_csi_buf.push(c as u8);
                        self.san_csi_len += 1;
                    }
                    _ => {
                        self.san_csi_overflow = true;
                    }
                },
                SanState::Osc => match ch {
                    '\x18' | '\x1a' => {
                        self.san_osc_buf.clear();
                        self.san_osc_poisoned = false;
                        self.san_state = SanState::Ground;
                    }
                    '\x07' | '\u{009c}' => {
                        if !self.san_osc_poisoned {
                            self.san_osc_buf.push(b'\x07');
                            out.extend_from_slice(&self.san_osc_buf);
                        }
                        self.san_osc_buf.clear();
                        self.san_osc_poisoned = false;
                        self.san_state = SanState::Ground;
                    }
                    '\x1b' => self.san_state = SanState::OscEsc,
                    _ => {
                        if !self.san_osc_poisoned {
                            let bytes = ch.encode_utf8(&mut enc).as_bytes();
                            if self.san_osc_buf.len().saturating_add(bytes.len())
                                <= MAX_OSC_RAW_BYTES
                            {
                                self.san_osc_buf.extend_from_slice(bytes);
                            } else {
                                self.san_osc_poisoned = true;
                            }
                        }
                    }
                },
                SanState::OscEsc => match ch {
                    '\x18' | '\x1a' => {
                        self.san_osc_buf.clear();
                        self.san_osc_poisoned = false;
                        self.san_state = SanState::Ground;
                    }
                    '\\' | '\x07' => {
                        if !self.san_osc_poisoned {
                            self.san_osc_buf.extend_from_slice(b"\x1b\\");
                            out.extend_from_slice(&self.san_osc_buf);
                        }
                        self.san_osc_buf.clear();
                        self.san_osc_poisoned = false;
                        self.san_state = SanState::Ground;
                    }
                    '\x1b' => {
                        // Double ESC inside OSC poisons this sequence until ST/BEL.
                        self.san_osc_poisoned = true;
                    }
                    _ => {
                        self.san_osc_poisoned = true;
                        self.san_state = SanState::Osc;
                    }
                },
                SanState::C1String => match ch {
                    '\u{009c}' | '\x07' | '\x18' | '\x1a' => self.san_state = SanState::Ground,
                    '\x1b' => self.san_state = SanState::C1StringEsc,
                    _ => {}
                },
                SanState::C1StringEsc => match ch {
                    '\\' | '\x07' | '\x18' | '\x1a' => self.san_state = SanState::Ground,
                    '\x1b' => {}
                    _ => self.san_state = SanState::C1String,
                },
            }
        }
        out
    }

    /// Returns visible screen rows coalesced into minimal style spans.
    pub fn visible_rows(&self, max_rows: usize) -> Vec<TerminalRenderRow> {
        let content = self.term.renderable_content();
        let take_rows = max_rows.min(self.rows);
        let mut grid_rows: Vec<Vec<(String, u8, CellStyle, bool)>> = vec![Vec::new(); self.rows];
        let mut row_cols: Vec<usize> = vec![0; self.rows];
        let show_cursor =
            content.display_offset == 0 && content.cursor.shape != CursorShape::Hidden;
        let cursor_pt = content.cursor.point;
        let display_offset = content.display_offset as i32;

        for indexed in content.display_iter {
            let cell = indexed.cell;
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let view_row_i32 = indexed.point.line.0 + display_offset;
            if view_row_i32 < 0 {
                continue;
            }
            let view_row = view_row_i32 as usize;
            if view_row >= self.rows {
                continue;
            }
            let col = indexed.point.column.0;
            let style = CellStyle {
                fg: map_alacritty_color(cell.fg, true),
                bg: map_alacritty_color(cell.bg, false),
                bold: cell.flags.contains(Flags::BOLD),
                dim: cell.flags.contains(Flags::DIM),
                italic: cell.flags.contains(Flags::ITALIC),
                underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
                inverse: cell.flags.contains(Flags::INVERSE),
            };
            let is_cursor =
                show_cursor && indexed.point.line == cursor_pt.line && col == cursor_pt.column.0;
            let ch = if cell.c == '\0' { ' ' } else { cell.c };
            let mut cell_text = String::with_capacity(4);
            cell_text.push(ch);
            if let Some(zw) = cell.zerowidth() {
                for &combining in zw {
                    cell_text.push(combining);
                }
            }
            let cell_width: u8 = if cell.flags.contains(Flags::WIDE_CHAR) {
                2
            } else {
                1
            };
            if let Some(row_buf) = grid_rows.get_mut(view_row) {
                let col_pos = &mut row_cols[view_row];
                while *col_pos < col {
                    row_buf.push((" ".to_owned(), 1, CellStyle::default(), false));
                    *col_pos = col_pos.saturating_add(1);
                }
                row_buf.push((cell_text, cell_width, style, is_cursor));
                *col_pos = col_pos.saturating_add(usize::from(cell_width));
            }
        }

        let start = self.rows.saturating_sub(take_rows);
        grid_rows
            .into_iter()
            .skip(start)
            .map(coalesce_grid_row)
            .collect()
    }

    /// Returns a plain-text snapshot of visible rows with trailing blank lines removed.
    pub fn plain_text_snapshot(&self) -> String {
        let mut lines: Vec<String> = self
            .visible_rows(self.rows)
            .into_iter()
            .map(|row| {
                let mut line = String::new();
                for span in row.spans {
                    line.push_str(&span.text);
                }
                line.trim_end().to_owned()
            })
            .collect();
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// Extracts plain UTF-8 text between two 0-based viewport `(row, col)` coordinates.
    pub fn extract_selection(&self, a: (usize, usize), b: (usize, usize)) -> String {
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        let grid = self.term.grid();
        let display_offset = grid.display_offset() as i32;
        let max_row = self.rows.saturating_sub(1);
        let max_col = self.cols.saturating_sub(1);
        let r0 = start.0.min(max_row);
        let r1 = end.0.min(max_row);
        let mut lines = Vec::with_capacity(r1.saturating_sub(r0) + 1);

        for view_row in r0..=r1 {
            let line = Line((view_row as i32) - display_offset);
            let mut c0 = if view_row == r0 {
                start.1.min(max_col)
            } else {
                0
            };
            if c0 > 0
                && grid[line][Column(c0)]
                    .flags
                    .contains(Flags::WIDE_CHAR_SPACER)
            {
                c0 -= 1;
            }
            let c1 = if view_row == r1 {
                end.1.min(max_col)
            } else {
                max_col
            };
            let mut s = String::new();
            for c in c0..=c1 {
                let cell = &grid[line][Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                s.push(if cell.c == '\0' { ' ' } else { cell.c });
                if let Some(zw) = cell.zerowidth() {
                    for &combining in zw {
                        s.push(combining);
                    }
                }
            }
            lines.push(s.trim_end().to_owned());
        }
        lines.join("\n")
    }

    /// Returns inclusive `(start, end)` bounds of the word under viewport `(row, col)`.
    pub fn word_bounds_at(&self, row: usize, col: usize) -> ((usize, usize), (usize, usize)) {
        let grid = self.term.grid();
        let display_offset = grid.display_offset() as i32;
        let clamped_row = row.min(self.rows.saturating_sub(1));
        let max_col = self.cols.saturating_sub(1);
        let mut clamped_col = col.min(max_col);
        let line = Line((clamped_row as i32) - display_offset);
        if clamped_col > 0
            && grid[line][Column(clamped_col)]
                .flags
                .contains(Flags::WIDE_CHAR_SPACER)
        {
            clamped_col -= 1;
        }
        let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':');
        if !is_word(grid[line][Column(clamped_col)].c) {
            let end_col = if grid[line][Column(clamped_col)]
                .flags
                .contains(Flags::WIDE_CHAR)
                && clamped_col < max_col
            {
                clamped_col + 1
            } else {
                clamped_col
            };
            return ((clamped_row, clamped_col), (clamped_row, end_col));
        }
        let mut left = clamped_col;
        while left > 0 {
            let prev = &grid[line][Column(left - 1)];
            if prev.flags.contains(Flags::WIDE_CHAR_SPACER) {
                if left >= 2 && is_word(grid[line][Column(left - 2)].c) {
                    left -= 2;
                    continue;
                }
                break;
            }
            if is_word(prev.c) {
                left -= 1;
            } else {
                break;
            }
        }
        let mut right = clamped_col;
        if grid[line][Column(right)].flags.contains(Flags::WIDE_CHAR) && right < max_col {
            right += 1;
        }
        while right < max_col {
            let next = &grid[line][Column(right + 1)];
            if is_word(next.c) {
                right += 1;
                if next.flags.contains(Flags::WIDE_CHAR) && right < max_col {
                    right += 1;
                }
            } else {
                break;
            }
        }
        ((clamped_row, left), (clamped_row, right))
    }

    /// Returns a helper point mapping viewport coordinates to grid points (used internally).
    #[allow(dead_code)]
    fn viewport_to_point(&self, row: usize, col: usize) -> Point {
        let display_offset = self.term.grid().display_offset() as i32;
        Point::new(
            Line((row.min(self.rows.saturating_sub(1)) as i32) - display_offset),
            Column(col.min(self.cols.saturating_sub(1))),
        )
    }
}

fn coalesce_grid_row(cells: Vec<(String, u8, CellStyle, bool)>) -> TerminalRenderRow {
    let last_used = cells
        .iter()
        .rposition(|(txt, _, style, is_cursor)| {
            *is_cursor || txt != " " || *style != CellStyle::default()
        })
        .map(|i| i + 1)
        .unwrap_or(0);
    if last_used == 0 {
        return TerminalRenderRow { spans: Vec::new() };
    }
    let mut spans: Vec<TerminalSpan> = Vec::new();
    for (txt, width, style, is_cursor) in cells.into_iter().take(last_used) {
        let byte_len = u16::try_from(txt.len()).unwrap_or(u16::MAX);
        if let Some(prev) = spans.last_mut()
            && !is_cursor
            && !prev.is_cursor
            && prev.fg == style.fg
            && prev.bg == style.bg
            && prev.bold == style.bold
            && prev.dim == style.dim
            && prev.italic == style.italic
            && prev.underline == style.underline
            && prev.inverse == style.inverse
        {
            prev.text.push_str(&txt);
            prev.cell_clusters.push((byte_len, width));
            continue;
        }
        spans.push(TerminalSpan {
            text: txt,
            cell_clusters: vec![(byte_len, width)],
            fg: style.fg,
            bg: style.bg,
            bold: style.bold,
            dim: style.dim,
            italic: style.italic,
            underline: style.underline,
            inverse: style.inverse,
            is_cursor,
        });
    }
    TerminalRenderRow { spans }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Validates pasted clipboard text with `DropPasteGuard` and applies optional DEC `?2004` framing.
pub fn format_pty_paste(raw: &str, bracketed_paste: bool) -> Result<String, String> {
    let guard = DropPasteGuard::new();
    let payload = guard.sanitize_text(raw).map_err(|e| e.to_string())?;
    let DropPastePayload::Text(clean) = payload else {
        return Err("unsupported paste payload".to_owned());
    };
    if bracketed_paste {
        Ok(format!("\x1b[200~{clean}\x1b[201~"))
    } else {
        Ok(clean)
    }
}

/// Encodes a GPUI keystroke event into raw VT100/PTY bytes, including `Alt`/`Option` and `F1..=F12`.
pub fn encode_keystroke_with_alt(
    key: &str,
    key_char: Option<&str>,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    if ctrl {
        if lower.len() == 1 {
            let b = lower.as_bytes()[0];
            if b.is_ascii_lowercase() {
                return Some(((b - b'a') + 1) as char).map(|c| c.to_string());
            }
            match b {
                b'[' => return Some("\x1b".to_owned()),
                b'\\' => return Some("\x1c".to_owned()),
                b']' => return Some("\x1d".to_owned()),
                b' ' => return Some("\x00".to_owned()),
                _ => {}
            }
        }
        if lower == "space" {
            return Some("\x00".to_owned());
        }
    }

    let base = match lower.as_str() {
        "enter" | "return" => Some("\r".to_owned()),
        "backspace" => Some(if alt {
            "\x1b\x7f".to_owned()
        } else {
            "\x7f".to_owned()
        }),
        "tab" => Some(if shift { "\x1b[Z" } else { "\t" }.to_owned()),
        "escape" => Some("\x1b".to_owned()),
        "up" => Some("\x1b[A".to_owned()),
        "down" => Some("\x1b[B".to_owned()),
        "right" => Some(if alt { "\x1bf" } else { "\x1b[C" }.to_owned()),
        "left" => Some(if alt { "\x1bb" } else { "\x1b[D" }.to_owned()),
        "home" => Some("\x1b[H".to_owned()),
        "end" => Some("\x1b[F".to_owned()),
        "pageup" => Some("\x1b[5~".to_owned()),
        "pagedown" => Some("\x1b[6~".to_owned()),
        "delete" => Some("\x1b[3~".to_owned()),
        "f1" => Some("\x1bOP".to_owned()),
        "f2" => Some("\x1bOQ".to_owned()),
        "f3" => Some("\x1bOR".to_owned()),
        "f4" => Some("\x1bOS".to_owned()),
        "f5" => Some("\x1b[15~".to_owned()),
        "f6" => Some("\x1b[17~".to_owned()),
        "f7" => Some("\x1b[18~".to_owned()),
        "f8" => Some("\x1b[19~".to_owned()),
        "f9" => Some("\x1b[20~".to_owned()),
        "f10" => Some("\x1b[21~".to_owned()),
        "f11" => Some("\x1b[23~".to_owned()),
        "f12" => Some("\x1b[24~".to_owned()),
        "space" => Some(" ".to_owned()),
        _ => match key_char {
            Some(ch) if !ch.is_empty() => {
                if ch.len() <= MAX_KEYSTROKE_BYTES
                    && !ch
                        .chars()
                        .any(|c| c.is_control() || is_bidi_or_invisible(c))
                {
                    Some(ch.to_owned())
                } else {
                    None
                }
            }
            _ if key.chars().count() == 1
                && key.len() <= MAX_KEYSTROKE_BYTES
                && !key
                    .chars()
                    .any(|c| c.is_control() || is_bidi_or_invisible(c)) =>
            {
                Some(key.to_owned())
            }
            _ => None,
        },
    };
    match base {
        Some(text) if alt && !text.starts_with('\x1b') => Some(format!("\x1b{text}")),
        other => other,
    }
}

/// Encodes a GPUI keystroke event into raw VT100/PTY bytes.
pub fn encode_keystroke(
    key: &str,
    key_char: Option<&str>,
    ctrl: bool,
    shift: bool,
) -> Option<String> {
    encode_keystroke_with_alt(key, key_char, ctrl, false, shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_text(row: &TerminalRenderRow) -> String {
        row.spans.iter().map(|s| s.text.as_str()).collect()
    }

    #[test]
    fn parses_sgr_colors_attributes_and_reset() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("\x1b[1;31mERR\x1b[0m \x1b[38;5;208m256\x1b[0m \x1b[38;2;12;34;56;7mRGB\x1b[0m");
        let rows = term.visible_rows(6);
        let spans = &rows[0].spans;
        assert_eq!(spans[0].text, "ERR");
        assert!(spans[0].bold);
        assert_eq!(spans[0].fg, TerminalColor::Ansi16(1));

        let s256 = spans
            .iter()
            .find(|s| s.text == "256")
            .unwrap_or_else(|| panic!("expected 256 span"));
        assert_eq!(s256.fg, TerminalColor::Indexed256(208));

        let srgb = spans
            .iter()
            .find(|s| s.text == "RGB")
            .unwrap_or_else(|| panic!("expected RGB span"));
        assert_eq!(srgb.fg, TerminalColor::Rgb(12, 34, 56));
        assert!(srgb.inverse);
    }

    #[test]
    fn parses_split_csi_sequence_across_chunks() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("\x1b[38;2;");
        term.feed("10;20;30mHi");
        let rows = term.visible_rows(6);
        assert_eq!(rows[0].spans[0].text, "Hi");
        assert_eq!(rows[0].spans[0].fg, TerminalColor::Rgb(10, 20, 30));
    }

    #[test]
    fn handles_cursor_overwrite_erase_and_scroll_region() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("hello world\rYES  ");
        assert_eq!(row_text(&term.visible_rows(6)[0]), "YES   world");

        term.feed("\r\x1b[5C\x1b[K");
        assert_eq!(row_text(&term.visible_rows(6)[0]).trim_end(), "YES");

        term.feed("\x1b[2J\x1b[Hfresh");
        let rows = term.visible_rows(6);
        assert_eq!(row_text(&rows[0]), "fresh ");
        assert_eq!(term.cursor_position(), (0, 5));

        // Verify DECSTBM scroll region preserves header row.
        term.feed("\x1b[2J\x1b[HHEADER\r\nR2\r\nR3\x1b[2;4r\x1b[4;1HLINE4\r\nLINE5");
        let rows = term.visible_rows(6);
        assert!(row_text(&rows[0]).starts_with("HEADER"));
    }

    #[test]
    fn switches_alternate_screen_and_tracks_bracketed_paste() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("primary");
        assert!(!term.is_alt_screen());
        assert!(!term.bracketed_paste_enabled());
        term.feed("\x1b[?2004h\x1b[?1049h\x1b[HALT");
        assert!(term.is_alt_screen());
        assert!(term.bracketed_paste_enabled());
        assert_eq!(row_text(&term.visible_rows(6)[0]), "ALT ");

        term.feed("\x1b[?1049l\x1b[?2004l");
        assert!(!term.is_alt_screen());
        assert!(!term.bracketed_paste_enabled());
        assert_eq!(row_text(&term.visible_rows(6)[0]), "primary ");
    }

    #[test]
    fn sanitizes_osc_title_and_drops_osc52() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("\x1b]2;zsh\tdev\x07");
        assert_eq!(term.title(), "zshdev");
        term.feed("\x1b]52;c;c2VjcmV0\x07");
        assert_eq!(term.title(), "zshdev");
    }

    #[test]
    fn extracts_selection_and_word_bounds_and_reflows_on_resize() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("cargo test_runner --all");
        assert_eq!(term.extract_selection((0, 0), (0, 10)), "cargo test_");
        let bounds = term.word_bounds_at(0, 8);
        assert_eq!(bounds, ((0, 6), (0, 16)));
        assert_eq!(term.extract_selection(bounds.0, bounds.1), "test_runner");

        term.resize(20, 6);
        assert_eq!(term.cols(), 20);
        assert_eq!(term.rows(), 6);
    }

    #[test]
    fn encodes_live_keystrokes_alt_and_sanitizes_paste() {
        assert_eq!(
            encode_keystroke("enter", None, false, false),
            Some("\r".to_owned())
        );
        assert_eq!(
            encode_keystroke("backspace", None, false, false),
            Some("\x7f".to_owned())
        );
        assert_eq!(
            encode_keystroke("tab", None, false, true),
            Some("\x1b[Z".to_owned())
        );
        assert_eq!(
            encode_keystroke("c", Some("c"), true, false),
            Some("\x03".to_owned())
        );
        assert_eq!(
            encode_keystroke_with_alt("b", Some("b"), false, true, false),
            Some("\x1bb".to_owned())
        );
        assert_eq!(
            encode_keystroke_with_alt("left", None, false, true, false),
            Some("\x1bb".to_owned())
        );
        assert_eq!(
            encode_keystroke_with_alt("f5", None, false, false, false),
            Some("\x1b[15~".to_owned())
        );
        assert_eq!(
            format_pty_paste("echo hi", true),
            Ok("\x1b[200~echo hi\x1b[201~".to_owned())
        );
        assert!(format_pty_paste("evil\x1b[201~rm -rf /", true).is_err());
    }

    #[test]
    fn resolves_ansi_tokens_without_hardcoded_tables() {
        let spec = srx_icons::theme::spec_for(srx_icons::theme::ThemeId::ShunyaDark, false);
        let ansi = spec.ansi();
        assert_eq!(TerminalColor::Default.to_fg_rgba8(ansi), ansi.terminal_fg);
        assert_eq!(
            TerminalColor::Default.to_bg_rgba8_with_ansi(ansi),
            ansi.terminal_bg
        );
        assert_eq!(
            TerminalColor::Ansi16(2).to_fg_rgba8(ansi),
            ansi.palette16[2]
        );
    }

    #[test]
    fn visible_rows_preserves_wide_cjk_emoji_and_combining_without_spacer_drift() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("日本語 🚀 e\u{0301}x");
        let rows = term.visible_rows(6);
        assert_eq!(row_text(&rows[0]), "日本語 🚀 e\u{0301}x ");
        // 日本語 (6) + space (1) + 🚀 (2) + space (1) + é (1) + x (1) = col 12.
        assert_eq!(term.cursor_position(), (0, 12));
        // Authoritative cell_clusters total width matches cursor column 12 plus cursor cell 1.
        let total_cols: usize = rows[0].spans.iter().map(TerminalSpan::total_cols).sum();
        assert_eq!(total_cols, 13);
        // Selecting from column 1 (the spacer half of '日') includes '日' without dropping it.
        assert_eq!(term.extract_selection((0, 1), (0, 3)), "日本");
        // Double-click word bounds on column 1 snaps to the full wide word (cols 0..=5).
        let wb = term.word_bounds_at(0, 1);
        assert_eq!(wb, ((0, 0), (0, 5)));
        assert_eq!(term.extract_selection(wb.0, wb.1), "日本語");
    }

    #[test]
    fn scrollback_cap_is_2000_and_plain_text_snapshot_clears() {
        assert_eq!(MAX_TERM_SCROLLBACK_LINES, 2_000);
        let mut term = TerminalScreen::new(40, 6);
        for i in 0..2_500 {
            term.feed(&format!("line-{i}\r\n"));
        }
        assert!(term.scrollback_len() <= MAX_TERM_SCROLLBACK_LINES);
        assert!(term.plain_text_snapshot().contains("line-2499"));
        term.clear();
        assert_eq!(term.scrollback_len(), 0);
        assert!(term.plain_text_snapshot().is_empty());
    }
}
