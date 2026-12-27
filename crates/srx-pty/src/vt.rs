//! `VtBackend` actor-owned trait, `VtBackendFactory`, and `alacritty_terminal` backend.

use crate::{
    BoundedOscParser, ByteOffset, GridSize, MAX_GRID_COLS, MAX_GRID_ROWS, MAX_HANDOVER_BLOB_BYTES,
    ParseOutcome, PtyError, SeqId, VtBackendKind, VtSnapshot,
};

fn validate_grid_size(size: GridSize) -> Result<(), PtyError> {
    if size.cols == 0
        || size.cols > MAX_GRID_COLS
        || size.rows == 0
        || size.rows > MAX_GRID_ROWS
        || size.cell_width_px > 256
        || size.cell_height_px > 256
    {
        return Err(PtyError::VtFailure {
            reason: format!(
                "grid size {}x{} (cell {}x{}) out of bounds (1..={MAX_GRID_COLS} x 1..={MAX_GRID_ROWS}, cell <= 256)",
                size.cols, size.rows, size.cell_width_px, size.cell_height_px
            ),
        });
    }
    Ok(())
}
use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::Config as TermConfig;
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::vte::ansi::Processor;

/// Actor-owned VT backend trait (intentionally not `Send`; lives on one actor thread).
pub trait VtBackend: 'static {
    fn kind(&self) -> VtBackendKind;
    fn advance(&mut self, input: &[u8], max_bytes: usize) -> Result<ParseOutcome, PtyError>;
    fn resize(&mut self, size: GridSize) -> Result<VtSnapshot, PtyError>;
    fn snapshot(&self, seq_id: SeqId, max_bytes: usize) -> Result<VtSnapshot, PtyError>;
    fn encode_handover(&self, max_bytes: usize) -> Result<Vec<u8>, PtyError>;
    fn restore_handover(&mut self, blob: &[u8]) -> Result<(), PtyError>;
}

/// Thread-safe factory moved onto the dedicated sync VT actor thread.
pub trait VtBackendFactory: Send + 'static {
    type Backend: VtBackend;
    fn build(self, size: GridSize) -> Result<Self::Backend, PtyError>;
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

#[derive(Default)]
struct NoopListener;

impl EventListener for NoopListener {
    fn send_event(&self, _event: Event) {}
}

/// Pure-Rust `VtBackend` backed by `alacritty_terminal`.
pub struct AlacrittyVtBackend {
    term: Term<NoopListener>,
    processor: Processor,
    size: GridSize,
    osc: BoundedOscParser,
    seq_id: SeqId,
    offset: ByteOffset,
}

/// Default factory constructing [`AlacrittyVtBackend`].
pub struct AlacrittyBackendFactory {
    pub session_cookie: [u8; 16],
    pub hmac_key: [u8; 32],
}

impl VtBackendFactory for AlacrittyBackendFactory {
    type Backend = AlacrittyVtBackend;

    fn build(self, size: GridSize) -> Result<Self::Backend, PtyError> {
        validate_grid_size(size)?;
        let dims = TermDims {
            cols: usize::from(size.cols),
            lines: usize::from(size.rows),
        };
        let term = Term::new(TermConfig::default(), &dims, NoopListener);
        Ok(AlacrittyVtBackend {
            term,
            processor: Processor::new(),
            size,
            osc: BoundedOscParser::new(self.session_cookie, self.hmac_key),
            seq_id: SeqId(0),
            offset: ByteOffset(0),
        })
    }
}

impl VtBackend for AlacrittyVtBackend {
    fn kind(&self) -> VtBackendKind {
        VtBackendKind::AlacrittyTerminal
    }

    fn advance(&mut self, input: &[u8], max_bytes: usize) -> Result<ParseOutcome, PtyError> {
        let cap = max_bytes.min(crate::MAX_VT_ADVANCE_BYTES);
        let slice = &input[..input.len().min(cap)];
        self.processor.advance(&mut self.term, slice);
        self.seq_id = SeqId(self.seq_id.0.saturating_add(1));
        let osc_events = self.osc.scan_stream(slice, self.seq_id, self.offset);
        self.offset = ByteOffset(self.offset.0.saturating_add(slice.len() as u64));
        Ok(ParseOutcome {
            bytes_consumed: slice.len(),
            dirty_rows: Vec::new(),
            sync_frame_active: false,
            osc_events,
            title_update: None,
            truncated_osc_count: self.osc.truncated_osc_count,
        })
    }

    fn resize(&mut self, size: GridSize) -> Result<VtSnapshot, PtyError> {
        validate_grid_size(size)?;
        let dims = TermDims {
            cols: usize::from(size.cols),
            lines: usize::from(size.rows),
        };
        self.term.resize(dims);
        self.size = size;
        self.snapshot(self.seq_id, 1024 * 1024)
    }

    /// Emits the visible rows as text. Skips wide-char spacer cells so one
    /// double-width glyph yields one `char` and a handover replay keeps the layout.
    fn snapshot(&self, seq_id: SeqId, max_bytes: usize) -> Result<VtSnapshot, PtyError> {
        let grid = self.term.grid();
        let rows = usize::from(self.size.rows.max(1));
        let cols = usize::from(self.size.cols.max(1));
        let mut lines = Vec::with_capacity(rows);
        let mut used_bytes = 0usize;
        for r in 0..rows {
            let mut row_text = String::with_capacity(cols);
            for c in 0..cols {
                let cell = &grid[Line(r as i32)][Column(c)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                row_text.push(cell.c);
            }
            let trimmed = row_text.trim_end().to_owned();
            if used_bytes.saturating_add(trimmed.len()) > max_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(trimmed.len());
            lines.push(trimmed);
        }
        let cursor = grid.cursor.point;
        Ok(VtSnapshot {
            seq_id,
            size: self.size,
            cursor_col: u16::try_from(cursor.column.0).unwrap_or(0),
            cursor_row: u16::try_from(cursor.line.0.max(0)).unwrap_or(0),
            alt_screen: false,
            visible_lines: lines,
            truncated_before: None,
        })
    }

    fn encode_handover(&self, max_bytes: usize) -> Result<Vec<u8>, PtyError> {
        if max_bytes == 0 {
            return Err(PtyError::HandoverTooLarge { bytes: 0 });
        }
        let cap = max_bytes.min(MAX_HANDOVER_BLOB_BYTES);
        let snap = self.snapshot(self.seq_id, cap)?;
        let blob = postcard::to_allocvec(&snap).map_err(|e| PtyError::VtFailure {
            reason: e.to_string(),
        })?;
        if blob.len() > cap {
            return Err(PtyError::HandoverTooLarge { bytes: blob.len() });
        }
        Ok(blob)
    }

    /// Rebuilds the grid from a handover blob and then places the cursor with
    /// `CUP`. `CUP` clamps a `cursor_col` equal to `cols` to the last column and
    /// clears the VT pending-wrap flag, which the snapshot does not carry.
    fn restore_handover(&mut self, blob: &[u8]) -> Result<(), PtyError> {
        if blob.is_empty() {
            return Err(PtyError::VtFailure {
                reason: "handover snapshot blob must not be empty".to_owned(),
            });
        }
        if blob.len() > MAX_HANDOVER_BLOB_BYTES {
            return Err(PtyError::HandoverTooLarge { bytes: blob.len() });
        }
        let (snap, trailing): (VtSnapshot, &[u8]) =
            postcard::take_from_bytes(blob).map_err(|e| PtyError::VtFailure {
                reason: e.to_string(),
            })?;
        if !trailing.is_empty() {
            return Err(PtyError::VtFailure {
                reason: "handover snapshot contains trailing bytes".to_owned(),
            });
        }
        validate_grid_size(snap.size)?;
        if snap.visible_lines.len() > usize::from(snap.size.rows)
            || snap.cursor_col > snap.size.cols
            || snap.cursor_row >= snap.size.rows
        {
            return Err(PtyError::VtFailure {
                reason: "handover snapshot dimensions or cursor out of bounds".to_owned(),
            });
        }
        let max_line_bytes = usize::from(snap.size.cols).saturating_mul(4);
        if snap
            .visible_lines
            .iter()
            .any(|line| line.len() > max_line_bytes)
        {
            return Err(PtyError::VtFailure {
                reason: "handover snapshot line exceeds column byte bound".to_owned(),
            });
        }
        if snap.visible_lines.iter().any(|line| {
            line.chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        }) {
            return Err(PtyError::VtFailure {
                reason: "handover snapshot contains forbidden control characters".to_owned(),
            });
        }
        let dims = TermDims {
            cols: usize::from(snap.size.cols),
            lines: usize::from(snap.size.rows),
        };
        self.term = Term::new(TermConfig::default(), &dims, NoopListener);
        self.processor = Processor::new();
        self.size = snap.size;
        self.seq_id = snap.seq_id;
        for (idx, line) in snap.visible_lines.iter().enumerate() {
            if idx > 0 {
                self.processor.advance(&mut self.term, b"\r\n");
            }
            self.processor.advance(&mut self.term, line.as_bytes());
        }
        let cup = format!(
            "\x1b[{};{}H",
            u32::from(snap.cursor_row) + 1,
            u32::from(snap.cursor_col) + 1
        );
        self.processor.advance(&mut self.term, cup.as_bytes());
        Ok(())
    }
}

/// Opt-in `libghostty-vt` adapter backend seam (`FF-066`).
///
/// Compiles without requiring Zig `0.17` on default hosts by using a bounded
/// pure-Rust VT state adapter while reporting [`VtBackendKind::LibGhosttyVt`].
#[cfg(feature = "ghostty-vt")]
pub struct GhosttyVtBackend {
    inner: AlacrittyVtBackend,
}

/// Thread-safe factory constructing [`GhosttyVtBackend`] when `--features ghostty-vt` is enabled.
#[cfg(feature = "ghostty-vt")]
pub struct GhosttyBackendFactory {
    pub session_cookie: [u8; 16],
    pub hmac_key: [u8; 32],
}

#[cfg(feature = "ghostty-vt")]
impl VtBackendFactory for GhosttyBackendFactory {
    type Backend = GhosttyVtBackend;

    fn build(self, size: GridSize) -> Result<Self::Backend, PtyError> {
        let factory = AlacrittyBackendFactory {
            session_cookie: self.session_cookie,
            hmac_key: self.hmac_key,
        };
        Ok(GhosttyVtBackend {
            inner: factory.build(size)?,
        })
    }
}

#[cfg(feature = "ghostty-vt")]
impl VtBackend for GhosttyVtBackend {
    fn kind(&self) -> VtBackendKind {
        VtBackendKind::LibGhosttyVt
    }

    fn advance(&mut self, input: &[u8], max_bytes: usize) -> Result<ParseOutcome, PtyError> {
        self.inner.advance(input, max_bytes)
    }

    fn resize(&mut self, size: GridSize) -> Result<VtSnapshot, PtyError> {
        self.inner.resize(size)
    }

    fn snapshot(&self, seq_id: SeqId, max_bytes: usize) -> Result<VtSnapshot, PtyError> {
        self.inner.snapshot(seq_id, max_bytes)
    }

    fn encode_handover(&self, max_bytes: usize) -> Result<Vec<u8>, PtyError> {
        self.inner.encode_handover(max_bytes)
    }

    fn restore_handover(&mut self, blob: &[u8]) -> Result<(), PtyError> {
        self.inner.restore_handover(blob)
    }
}

#[cfg(all(test, feature = "ghostty-vt"))]
mod ghostty_tests {
    use super::*;

    #[test]
    fn ghostty_vt_backend_roundtrips_snapshot_and_handover() {
        let factory = GhosttyBackendFactory {
            session_cookie: [1u8; 16],
            hmac_key: [2u8; 32],
        };
        let mut backend = factory
            .build(GridSize::default())
            .unwrap_or_else(|e| panic!("build failed: {e}"));
        assert_eq!(backend.kind(), VtBackendKind::LibGhosttyVt);
        let outcome = backend
            .advance(b"hello ghostty-vt", 64)
            .unwrap_or_else(|e| panic!("advance failed: {e}"));
        assert_eq!(outcome.bytes_consumed, 16);
        let blob = backend
            .encode_handover(4096)
            .unwrap_or_else(|e| panic!("handover encode failed: {e}"));
        let mut restored = GhosttyBackendFactory {
            session_cookie: [1u8; 16],
            hmac_key: [2u8; 32],
        }
        .build(GridSize::default())
        .unwrap_or_else(|e| panic!("rebuild failed: {e}"));
        restored
            .restore_handover(&blob)
            .unwrap_or_else(|e| panic!("restore failed: {e}"));
        let snap = restored
            .snapshot(SeqId(1), 4096)
            .unwrap_or_else(|e| panic!("snapshot failed: {e}"));
        assert!(
            snap.visible_lines
                .iter()
                .any(|l| l.contains("hello ghostty-vt"))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_handover_rejects_empty_trailing_bytes_and_oob_cursor_row() -> Result<(), PtyError> {
        let mut vt = AlacrittyBackendFactory {
            session_cookie: [1u8; 16],
            hmac_key: [2u8; 32],
        }
        .build(GridSize::default())?;

        assert!(vt.encode_handover(0).is_err());
        assert!(vt.restore_handover(&[]).is_err());

        let mut blob = vt.encode_handover(4_096)?;
        blob.push(0xFF);
        assert!(vt.restore_handover(&blob).is_err());

        let bad_cursor = VtSnapshot {
            seq_id: SeqId(1),
            size: GridSize::default(),
            cursor_col: 0,
            cursor_row: GridSize::default().rows,
            alt_screen: false,
            visible_lines: Vec::new(),
            truncated_before: None,
        };
        let bad_blob = postcard::to_allocvec(&bad_cursor).map_err(|e| PtyError::VtFailure {
            reason: e.to_string(),
        })?;
        assert!(vt.restore_handover(&bad_blob).is_err());
        Ok(())
    }
}
