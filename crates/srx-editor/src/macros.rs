//! Declarative macros, soft-undo cursor history, and edit-shifted bookmarks (`FF-175`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean (clock injected via [`MonotonicClock`]).

use crate::buffer::{MultiCursorState, TextEdit};
use serde::{Deserialize, Serialize};
use srx_proto::ByteOffset;
use std::collections::{BTreeSet, VecDeque};
use thiserror::Error;

/// Maximum operations allowed inside one [`DeclarativeMacro`].
pub const MAX_MACRO_STEPS: usize = 4_096;

/// Maximum execution time budget in milliseconds for one macro playback run.
pub const MAX_MACRO_FUEL_MS: u64 = 50;

/// Maximum selection snapshots retained inside [`SoftUndoStack`].
pub const MAX_SOFT_UNDO_ENTRIES: usize = 256;

/// Maximum UTF-8 JSON bytes accepted by [`DeclarativeMacro::from_json`].
pub const MAX_MACRO_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Maximum UTF-8 byte length for a macro name.
pub const MAX_MACRO_NAME_BYTES: usize = 128;

/// Maximum total UTF-8 bytes inserted across all `InsertText` steps in one macro.
pub const MAX_MACRO_INSERT_TEXT_BYTES: usize = 64 * 1024;

/// Maximum bookmark anchors retained inside one [`BookmarkSet`].
pub const MAX_BOOKMARKS: usize = 4_096;

fn is_valid_macro_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MACRO_NAME_BYTES
        && name.trim() == name
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'
                        | '\u{1160}'
                        | '\u{17B4}'
                        | '\u{17B5}'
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
        })
}

/// Caller-supplied monotonic clock for bounded macro execution on native and `wasm32`.
pub trait MonotonicClock {
    fn elapsed_ms(&self) -> u64;
}

/// Direction for [`EditorMacroOp::DeleteRange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeleteDir {
    Backward,
    Forward,
}

/// Motion unit for [`EditorMacroOp::DeleteRange`] and [`EditorMacroOp::MoveCursor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MotionUnit {
    Char,
    Word,
    LineBoundary,
    Line,
}

/// Closed declarative macro operation enum (zero script evaluation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum EditorMacroOp {
    InsertText {
        text: String,
    },
    DeleteRange {
        direction: DeleteDir,
        unit: MotionUnit,
    },
    MoveCursor {
        unit: MotionUnit,
        extend: bool,
    },
    AddNextMatch,
    SkipNextMatch,
    SelectAllMatches,
    ToggleBookmark,
    FindNext,
    FindPrev,
    Reindent,
}

/// Errors emitted while decoding, recording, or replaying a [`DeclarativeMacro`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MacroError {
    #[error("macro exceeds maximum step count {limit}")]
    StepLimitExceeded { limit: usize },
    #[error("macro exceeded fuel budget {limit_ms} ms")]
    FuelLimitExceeded { limit_ms: u64 },
    #[error("macro codec error: {0}")]
    Codec(String),
}

/// Bounded declarative macro persisted as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeMacro {
    pub name: String,
    pub steps: Vec<EditorMacroOp>,
}

impl DeclarativeMacro {
    fn validate(&self) -> Result<(), MacroError> {
        if !is_valid_macro_name(&self.name) {
            return Err(MacroError::Codec("invalid macro name".to_owned()));
        }
        if self.steps.len() > MAX_MACRO_STEPS {
            return Err(MacroError::StepLimitExceeded {
                limit: MAX_MACRO_STEPS,
            });
        }
        let mut insert_bytes = 0usize;
        for step in &self.steps {
            if let EditorMacroOp::InsertText { text } = step {
                insert_bytes = insert_bytes.saturating_add(text.len());
                if insert_bytes > MAX_MACRO_INSERT_TEXT_BYTES {
                    return Err(MacroError::Codec(format!(
                        "macro insert text exceeds {MAX_MACRO_INSERT_TEXT_BYTES} bytes"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Serializes this macro to JSON.
    pub fn to_json(&self) -> Result<String, MacroError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|e| MacroError::Codec(e.to_string()))
    }

    /// Parses and validates a macro from JSON.
    pub fn from_json(raw: &str) -> Result<Self, MacroError> {
        if raw.len() > MAX_MACRO_JSON_BYTES {
            return Err(MacroError::Codec(format!(
                "macro JSON exceeds {MAX_MACRO_JSON_BYTES} bytes"
            )));
        }
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| MacroError::Codec(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Executes each step sequentially with step and fuel enforcement.
    ///
    /// Returns the number of steps completed.
    pub fn execute_bounded<C, F, E>(
        &self,
        clock: &C,
        max_fuel_ms: u64,
        mut apply_step: F,
    ) -> Result<usize, MacroReplayError<E>>
    where
        C: MonotonicClock,
        F: FnMut(&EditorMacroOp) -> Result<(), E>,
    {
        self.validate().map_err(MacroReplayError::Macro)?;
        let budget = max_fuel_ms.min(MAX_MACRO_FUEL_MS);
        let mut executed = 0usize;
        for step in &self.steps {
            if clock.elapsed_ms() > budget {
                return Err(MacroReplayError::Macro(MacroError::FuelLimitExceeded {
                    limit_ms: budget,
                }));
            }
            apply_step(step).map_err(MacroReplayError::Handler)?;
            executed = executed.saturating_add(1);
        }
        Ok(executed)
    }
}

/// Combined error emitted by [`DeclarativeMacro::execute_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacroReplayError<E> {
    Macro(MacroError),
    Handler(E),
}

/// Stateful recorder that builds a bounded [`DeclarativeMacro`].
#[derive(Debug, Clone, Default)]
pub struct MacroRecorder {
    recording: bool,
    steps: Vec<EditorMacroOp>,
    insert_bytes: usize,
}

impl MacroRecorder {
    /// Starts a fresh recording buffer.
    pub fn start(&mut self) {
        self.steps.clear();
        self.insert_bytes = 0;
        self.recording = true;
    }

    /// Returns `true` when recording is active.
    pub const fn is_recording(&self) -> bool {
        self.recording
    }

    /// Appends one operation if recording is active.
    pub fn record(&mut self, op: EditorMacroOp) -> Result<(), MacroError> {
        if !self.recording {
            return Ok(());
        }
        if self.steps.len() >= MAX_MACRO_STEPS {
            return Err(MacroError::StepLimitExceeded {
                limit: MAX_MACRO_STEPS,
            });
        }
        if let EditorMacroOp::InsertText { ref text } = op {
            let next_bytes = self.insert_bytes.saturating_add(text.len());
            if next_bytes > MAX_MACRO_INSERT_TEXT_BYTES {
                return Err(MacroError::Codec(format!(
                    "macro insert text exceeds {MAX_MACRO_INSERT_TEXT_BYTES} bytes"
                )));
            }
            self.insert_bytes = next_bytes;
        }
        self.steps.push(op);
        Ok(())
    }

    /// Stops recording and returns the completed [`DeclarativeMacro`].
    pub fn stop(&mut self, name: impl Into<String>) -> DeclarativeMacro {
        self.recording = false;
        self.insert_bytes = 0;
        DeclarativeMacro {
            name: name.into(),
            steps: std::mem::take(&mut self.steps),
        }
    }
}

/// Bounded soft-undo stack for cursor/selection snapshots (`Primary+U` / `Primary+Shift+U`).
#[derive(Debug, Clone)]
pub struct SoftUndoStack {
    undo: VecDeque<MultiCursorState>,
    redo: Vec<MultiCursorState>,
    max_entries: usize,
}

impl Default for SoftUndoStack {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftUndoStack {
    /// Creates a soft-undo stack capped at [`MAX_SOFT_UNDO_ENTRIES`].
    pub fn new() -> Self {
        Self {
            undo: VecDeque::new(),
            redo: Vec::new(),
            max_entries: MAX_SOFT_UNDO_ENTRIES,
        }
    }

    /// Creates a stack with a custom cap clamped to `1..=MAX_SOFT_UNDO_ENTRIES`.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            undo: VecDeque::new(),
            redo: Vec::new(),
            max_entries: max_entries.clamp(1, MAX_SOFT_UNDO_ENTRIES),
        }
    }

    /// Pushes a selection snapshot and clears the redo branch.
    pub fn push(&mut self, state: MultiCursorState) {
        if self.undo.back() == Some(&state) {
            return;
        }
        if self.undo.len() >= self.max_entries {
            self.undo.pop_front();
        }
        self.undo.push_back(state);
        self.redo.clear();
    }

    /// Steps back to the previous selection snapshot.
    pub fn undo(&mut self, current: &MultiCursorState) -> Option<MultiCursorState> {
        let prev = self.undo.pop_back()?;
        self.redo.push(current.clone());
        Some(prev)
    }

    /// Steps forward to the next selection snapshot.
    pub fn redo(&mut self, current: &MultiCursorState) -> Option<MultiCursorState> {
        let next = self.redo.pop()?;
        if self.undo.len() >= self.max_entries {
            self.undo.pop_front();
        }
        self.undo.push_back(current.clone());
        Some(next)
    }

    /// Returns the number of undo snapshots retained.
    pub fn len(&self) -> usize {
        self.undo.len()
    }

    /// Returns `true` when no undo snapshot is retained.
    pub fn is_empty(&self) -> bool {
        self.undo.is_empty()
    }
}

/// Edit-shifted byte anchor for one bookmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BookmarkAnchor {
    pub offset: ByteOffset,
}

/// Sorted set of bookmarks that shifts cleanly across edits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BookmarkSet {
    anchors: BTreeSet<u64>,
}

impl BookmarkSet {
    /// Creates an empty bookmark set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Toggles a bookmark at `offset`. Returns `true` if inserted, `false` if removed or at cap.
    pub fn toggle(&mut self, offset: ByteOffset) -> bool {
        if !self.anchors.remove(&offset.0) {
            if self.anchors.len() >= MAX_BOOKMARKS {
                return false;
            }
            self.anchors.insert(offset.0);
            true
        } else {
            false
        }
    }

    /// Removes all bookmarks.
    pub fn clear(&mut self) {
        self.anchors.clear();
    }

    /// Returns all bookmarked byte offsets in ascending order.
    pub fn list(&self) -> Vec<BookmarkAnchor> {
        self.anchors
            .iter()
            .copied()
            .map(|b| BookmarkAnchor {
                offset: ByteOffset(b),
            })
            .collect()
    }

    /// Returns the next bookmark strictly after `offset`, wrapping to the first bookmark.
    pub fn next_after(&self, offset: ByteOffset) -> Option<BookmarkAnchor> {
        let next = self
            .anchors
            .range((
                std::ops::Bound::Excluded(offset.0),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .or_else(|| self.anchors.iter().next())?;
        Some(BookmarkAnchor {
            offset: ByteOffset(*next),
        })
    }

    /// Returns the previous bookmark strictly before `offset`, wrapping to the last bookmark.
    pub fn prev_before(&self, offset: ByteOffset) -> Option<BookmarkAnchor> {
        let prev = self
            .anchors
            .range(..offset.0)
            .next_back()
            .or_else(|| self.anchors.iter().next_back())?;
        Some(BookmarkAnchor {
            offset: ByteOffset(*prev),
        })
    }

    /// Shifts anchors across a non-overlapping batch of [`TextEdit`]s.
    ///
    /// Anchors inside a deleted/replaced range clamp to the edit start.
    pub fn adjust_for_edits(&mut self, edits: &[TextEdit]) {
        if edits.is_empty() || self.anchors.is_empty() {
            return;
        }
        let mut sorted: Vec<&TextEdit> = edits.iter().collect();
        sorted.sort_by_key(|e| (e.range.start.0, e.range.end.0));

        let mut updated = BTreeSet::new();
        for &anchor in &self.anchors {
            let mut shift: i128 = 0;
            let mut pos = anchor;
            for edit in &sorted {
                let s = edit.range.start.0;
                let e = edit.range.end.0;
                if e < s {
                    continue;
                }
                if anchor < s {
                    break;
                }
                if anchor >= s && anchor < e {
                    let clamped = (s as i128).saturating_add(shift).max(0);
                    pos = u64::try_from(clamped).unwrap_or(0);
                    break;
                }
                let old_len = e.saturating_sub(s) as i128;
                let new_len = edit.replacement.len() as i128;
                shift = shift.saturating_add(new_len).saturating_sub(old_len);
                let shifted = (anchor as i128).saturating_add(shift).max(0);
                pos = u64::try_from(shifted).unwrap_or(0);
            }
            updated.insert(pos);
        }
        self.anchors = updated;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::CursorSelection;
    use srx_proto::CharOffset;
    use std::cell::Cell;

    struct StepClock(Cell<u64>, u64);

    impl MonotonicClock for StepClock {
        fn elapsed_ms(&self) -> u64 {
            let v = self.0.get();
            self.0.set(v.saturating_add(self.1));
            v
        }
    }

    #[test]
    fn macro_roundtrip_and_fuel_cap() {
        let mut rec = MacroRecorder::default();
        rec.start();
        let _ = rec.record(EditorMacroOp::InsertText {
            text: "hi".to_owned(),
        });
        let _ = rec.record(EditorMacroOp::AddNextMatch);
        let _ = rec.record(EditorMacroOp::Reindent);
        let m = rec.stop("demo");
        let raw = match m.to_json() {
            Ok(s) => s,
            Err(err) => panic!("serialize failed: {err}"),
        };
        let parsed = match DeclarativeMacro::from_json(&raw) {
            Ok(v) => v,
            Err(err) => panic!("parse failed: {err}"),
        };
        assert_eq!(parsed.steps.len(), 3);

        let clock = StepClock(Cell::new(0), 30);
        let err = parsed.execute_bounded(&clock, MAX_MACRO_FUEL_MS, |_op| Ok::<(), ()>(()));
        assert!(matches!(
            err,
            Err(MacroReplayError::Macro(
                MacroError::FuelLimitExceeded { .. }
            ))
        ));
    }

    #[test]
    fn soft_undo_and_bookmark_shifts() {
        let mut soft = SoftUndoStack::with_max_entries(4);
        let a = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let b = MultiCursorState::new(CursorSelection::caret(CharOffset(5)));
        soft.push(a.clone());
        assert_eq!(soft.undo(&b), Some(a));
        assert_eq!(
            soft.redo(&MultiCursorState::new(CursorSelection::caret(CharOffset(
                1
            )))),
            Some(b)
        );

        let mut bm = BookmarkSet::new();
        assert!(bm.toggle(ByteOffset(10)));
        assert!(bm.toggle(ByteOffset(30)));
        bm.adjust_for_edits(&[TextEdit {
            range: ByteOffset(0)..ByteOffset(5),
            replacement: "hello world".to_owned(), // +6 bytes
        }]);
        assert_eq!(
            bm.list(),
            vec![
                BookmarkAnchor {
                    offset: ByteOffset(16)
                },
                BookmarkAnchor {
                    offset: ByteOffset(36)
                }
            ]
        );
        // Deletion spanning bookmark clamps to edit start.
        bm.adjust_for_edits(&[TextEdit {
            range: ByteOffset(14)..ByteOffset(20),
            replacement: String::new(),
        }]);
        assert_eq!(bm.list()[0].offset, ByteOffset(14));
        assert_eq!(
            bm.next_after(ByteOffset(14)).map(|x| x.offset),
            Some(ByteOffset(30))
        );
    }

    #[test]
    fn macro_enforces_name_json_and_insert_caps_and_bookmark_wraps_u64_max() {
        assert!(DeclarativeMacro::from_json(&" ".repeat(MAX_MACRO_JSON_BYTES + 1)).is_err());
        let bad_name = DeclarativeMacro {
            name: "bad\u{202E}name".to_owned(),
            steps: vec![],
        };
        assert!(bad_name.to_json().is_err());

        let mut rec = MacroRecorder::default();
        rec.start();
        assert!(
            rec.record(EditorMacroOp::InsertText {
                text: "a".repeat(MAX_MACRO_INSERT_TEXT_BYTES + 1),
            })
            .is_err()
        );

        let mut bm = BookmarkSet::new();
        assert!(bm.toggle(ByteOffset(10)));
        assert!(bm.toggle(ByteOffset(u64::MAX)));
        assert_eq!(
            bm.next_after(ByteOffset(u64::MAX)).map(|b| b.offset),
            Some(ByteOffset(10))
        );
    }
}
