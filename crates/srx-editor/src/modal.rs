//! Modal keymap engine, `Goto Anything`, leader HUD, `Tab` arbitration (`U-03`),
//! `Zeta2` partial ghost-prediction acceptance (`VER-SURF-04`, `20`, `36`, `38`),
//! and full clean-room Vim/Helix modal execution engine (`FF-149`).

use crate::buffer::{CursorSelection, MultiCursorState, RopeBuffer, TextBuffer, TextEdit};
use crate::folding::find_matching_bracket;
use crate::undo_tree::UndoTree;
use serde::{Deserialize, Serialize};
use srx_proto::{BufferRev, ByteOffset, CharOffset};
use std::collections::BTreeMap;

/// Maximum numeric count prefix accepted by the Vim/Helix engine.
pub const MAX_MODAL_COUNT: usize = 999;
/// Maximum number of keys retained per recorded macro register.
const MAX_MACRO_KEYS: usize = 1_024;
/// Maximum replay recursion depth for nested `@a` macro invocations.
const MAX_MACRO_DEPTH: usize = 8;
/// Maximum total keystrokes executed across one top-level `@a` macro replay.
pub const MAX_MACRO_REPLAY_STEPS: usize = 4_096;
/// Maximum byte length accepted in modal `:` command and `/` or `?` search buffers.
pub const MAX_MODAL_CMD_BYTES: usize = 4_096;
/// Maximum byte length retained in any modal register (including uppercase append).
pub const MAX_REGISTER_BYTES: usize = 1024 * 1024;
/// Maximum estimated output bytes allowed for `:s/` and `:%s/` substitution commands.
pub const MAX_EX_SUBST_BYTES: usize = 4 * 1024 * 1024;

/// Active modal keymap family (`specs/surfaces.md` Section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum KeymapMode {
    #[default]
    Cua,
    Vim,
    Helix,
}

/// Vim modal sub-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum VimSubMode {
    #[default]
    Normal,
    Insert,
    Visual,
    VisualLine,
    VisualBlock,
    Command,
}

/// Helix modal sub-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum HelixSubMode {
    #[default]
    Normal,
    Insert,
    Select,
    Space,
    Goto,
    Match,
}

/// Single keystroke fed into the modal execution engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalKey {
    pub key: String,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

impl ModalKey {
    /// Creates a plain unmodified key event.
    pub fn plain(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    /// Creates a `Ctrl+<key>` event.
    pub fn ctrl(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            ctrl: true,
            alt: false,
            shift: false,
        }
    }
}

/// Value stored in a Vim/Helix register.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModalRegister {
    pub text: String,
    pub linewise: bool,
}

/// Result returned after executing one keystroke in [`DefaultModalEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModalOutcome {
    pub handled: bool,
    pub status_hint: Option<String>,
    pub ex_command: Option<String>,
    pub dirty: bool,
}

/// Parsed `Goto Anything` overlay query (`specs/surfaces.md` Section 2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GotoQuery {
    File(String),
    Symbol(String),
    Line(u64),
    Command(String),
}

impl GotoQuery {
    /// Parses `@symbol`, `:line`, `>command`, or plain file query.
    pub fn parse(input: &str) -> Self {
        let trimmed = input.trim();
        if let Some(sym) = trimmed.strip_prefix('@') {
            Self::Symbol(sym.trim().to_owned())
        } else if let Some(cmd) = trimmed.strip_prefix('>') {
            Self::Command(cmd.trim().to_owned())
        } else if let Some(line_raw) = trimmed.strip_prefix(':') {
            let line = line_raw
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|&n| n >= 1)
                .unwrap_or(1);
            Self::Line(line)
        } else {
            Self::File(trimmed.to_owned())
        }
    }
}

/// Compound `Goto Anything` query supporting `file@symbol:line[:col]`, `file#word`, and `##word` (`FF-175`).
///
/// Precedence: `##word` > `file#word` / `#word` > `file@sym:line[:col]` > `@sym` > `:line[:col]` > `file`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompoundGotoQuery {
    pub file_query: String,
    pub symbol: Option<String>,
    pub line: Option<u32>,
    pub col: Option<u32>,
    pub word: Option<String>,
    pub workspace_word: bool,
}

impl CompoundGotoQuery {
    /// Parses a compound query while probing `path_exists` before peeling trailing suffixes.
    pub fn parse<F: Fn(&str) -> bool>(input: &str, path_exists: F) -> Self {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Self::default();
        }
        if let Some(word) = trimmed.strip_prefix("##") {
            return Self {
                word: Some(word.trim().to_owned()),
                workspace_word: true,
                ..Self::default()
            };
        }
        // Check exact path match before stripping `@`, `#`, or `:` (handles `@scope/pkg/file.ts`).
        if path_exists(trimmed) {
            return Self {
                file_query: trimmed.to_owned(),
                ..Self::default()
            };
        }
        if let Some(hash_idx) = trimmed.find('#') {
            let left = trimmed[..hash_idx].trim();
            let word = trimmed[hash_idx + 1..].trim();
            return Self {
                file_query: left.to_owned(),
                word: (!word.is_empty()).then(|| word.to_owned()),
                workspace_word: false,
                ..Self::default()
            };
        }
        if let Some(at_idx) = trimmed.rfind('@') {
            let left = trimmed[..at_idx].trim();
            let right = trimmed[at_idx + 1..].trim();
            let (sym, line, col) = split_symbol_and_line_col(right);
            if !left.is_empty() || path_exists(trimmed) {
                return Self {
                    file_query: left.to_owned(),
                    symbol: (!sym.is_empty()).then(|| sym.to_owned()),
                    line,
                    col,
                    ..Self::default()
                };
            }
            return Self {
                symbol: (!sym.is_empty()).then(|| sym.to_owned()),
                line,
                col,
                ..Self::default()
            };
        }
        if let Some(colon_raw) = trimmed.strip_prefix(':') {
            let (line, col) = parse_line_col(colon_raw);
            return Self {
                line,
                col,
                ..Self::default()
            };
        }
        if let Some(colon_idx) = trimmed.rfind(':') {
            let left = trimmed[..colon_idx].trim();
            let suffix = trimmed[colon_idx + 1..].trim();
            if suffix.chars().all(|c| c.is_ascii_digit()) && !suffix.is_empty() {
                if let Some(prev_colon) = left.rfind(':') {
                    let prev_left = left[..prev_colon].trim();
                    let prev_digits = left[prev_colon + 1..].trim();
                    if !prev_digits.is_empty() && prev_digits.chars().all(|c| c.is_ascii_digit()) {
                        return Self {
                            file_query: prev_left.to_owned(),
                            line: prev_digits.parse::<u32>().ok().filter(|&n| n >= 1),
                            col: suffix.parse::<u32>().ok().filter(|&n| n >= 1),
                            ..Self::default()
                        };
                    }
                }
                return Self {
                    file_query: left.to_owned(),
                    line: suffix.parse::<u32>().ok().filter(|&n| n >= 1),
                    ..Self::default()
                };
            }
        }
        Self {
            file_query: trimmed.to_owned(),
            ..Self::default()
        }
    }
}

fn split_symbol_and_line_col(raw: &str) -> (&str, Option<u32>, Option<u32>) {
    if let Some(idx) = raw.find(':') {
        let sym = raw[..idx].trim();
        let (line, col) = parse_line_col(&raw[idx + 1..]);
        (sym, line, col)
    } else {
        (raw.trim(), None, None)
    }
}

fn parse_line_col(raw: &str) -> (Option<u32>, Option<u32>) {
    let mut parts = raw.split(':');
    let line = parts
        .next()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&n| n >= 1);
    let col = parts
        .next()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&n| n >= 1);
    (line, col)
}

/// Entry displayed inside the leader HUD (`which-key` overlay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderHudEntry {
    pub chord: String,
    pub label: String,
    pub command_id: String,
    pub is_group: bool,
}

/// Normative modal keymap engine trait (`specs/surfaces.md` Section 2.1).
pub trait ModalEngine: Send + Sync {
    fn mode(&self) -> KeymapMode;
    fn set_mode(&mut self, mode: KeymapMode);
    fn leader_hud(&self, prefix: &str) -> Vec<LeaderHudEntry>;
    fn jump_labels(&self, count: usize) -> Vec<String>;
}

/// Arbitrates `Tab` when LSP completions and `Zeta2` predictions appear together (`U-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum TabArbitrationPolicy {
    #[default]
    LspMenuFirst,
    PredictionFirst,
    DedicatedKey,
}

/// Single winning outcome emitted by [`arbitrate_tab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TabDecision {
    AcceptLsp,
    AcceptPrediction,
    InsertTab,
    Noop,
}

/// Arbitrates `Tab` without dual-apply collisions (`VER-SURF-20`).
pub fn arbitrate_tab(
    policy: TabArbitrationPolicy,
    lsp_menu_open: bool,
    prediction_active: bool,
    dedicated_key: bool,
) -> TabDecision {
    match policy {
        TabArbitrationPolicy::LspMenuFirst => {
            if lsp_menu_open {
                TabDecision::AcceptLsp
            } else if prediction_active {
                TabDecision::AcceptPrediction
            } else {
                TabDecision::InsertTab
            }
        }
        TabArbitrationPolicy::PredictionFirst => {
            if prediction_active {
                TabDecision::AcceptPrediction
            } else if lsp_menu_open {
                TabDecision::AcceptLsp
            } else {
                TabDecision::InsertTab
            }
        }
        TabArbitrationPolicy::DedicatedKey => {
            if dedicated_key {
                if prediction_active {
                    TabDecision::AcceptPrediction
                } else {
                    TabDecision::Noop
                }
            } else if lsp_menu_open {
                TabDecision::AcceptLsp
            } else {
                TabDecision::InsertTab
            }
        }
    }
}

/// Inline ghost-text prediction bound to one `BufferRev` (`specs/surfaces.md` Section 2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostPredictionState {
    pub target_line: u64,
    pub suggestion: String,
    pub buffer_rev: BufferRev,
}

/// Granularity for `Zeta2` partial ghost-prediction acceptance (`VER-SURF-38`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PartialAcceptKind {
    Word,
    Line,
    Hunk,
}

/// Accepts part (or all) of a ghost prediction if its `BufferRev` still matches.
pub fn accept_prediction_partial(
    state: &GhostPredictionState,
    current_rev: BufferRev,
    kind: PartialAcceptKind,
) -> Option<(String, Option<GhostPredictionState>)> {
    if state.buffer_rev != current_rev || state.suggestion.is_empty() {
        return None;
    }
    let text = state.suggestion.as_str();
    let split_at = match kind {
        PartialAcceptKind::Hunk => text.len(),
        PartialAcceptKind::Line => match text.find('\n') {
            Some(idx) => idx + 1,
            None => text.len(),
        },
        PartialAcceptKind::Word => {
            let mut seen_non_ws = false;
            let mut end = text.len();
            for (idx, ch) in text.char_indices() {
                if ch.is_whitespace() {
                    if seen_non_ws {
                        end = idx;
                        break;
                    }
                } else {
                    seen_non_ws = true;
                }
            }
            end
        }
    };
    let (accepted, rest) = text.split_at(split_at);
    let remaining = if rest.is_empty() {
        None
    } else {
        Some(GhostPredictionState {
            target_line: state.target_line + accepted.matches('\n').count() as u64,
            suggestion: rest.to_owned(),
            buffer_rev: current_rev,
        })
    };
    Some((accepted.to_owned(), remaining))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingOp {
    Delete,
    Change,
    Yank,
    Indent,
    Dedent,
    Lowercase,
    Uppercase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingCharMotion {
    FindFwd,
    FindBack,
    TillFwd,
    TillBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PendingWait {
    #[default]
    None,
    Register,
    MarkSet,
    MarkJump {
        exact: bool,
    },
    MacroRecord,
    MacroPlay,
    ReplaceChar,
    TextObj {
        around: bool,
    },
    CharMotion(PendingCharMotion),
    PrefixG,
    Search {
        forward: bool,
    },
}

/// Default modal engine covering CUA, Vim, and Helix modes plus stateful key execution.
#[derive(Debug, Clone, Default)]
pub struct DefaultModalEngine {
    mode: KeymapMode,
    vim_sub: VimSubMode,
    helix_sub: HelixSubMode,
    count_buf: Option<usize>,
    pending_op: Option<PendingOp>,
    pending_wait: PendingWait,
    selected_register: Option<char>,
    registers: BTreeMap<char, ModalRegister>,
    marks: BTreeMap<char, u64>,
    macros: BTreeMap<char, Vec<ModalKey>>,
    recording_macro: Option<char>,
    last_macro: Option<char>,
    command_buf: String,
    search_buf: String,
    last_search: Option<(String, bool)>,
    last_char_motion: Option<(PendingCharMotion, char)>,
    dot_keys: Vec<ModalKey>,
    capture_dot: bool,
    dot_replaying: bool,
    macro_depth: usize,
    macro_steps_remaining: usize,
    timestamp_seq: u64,
    visual_anchor: Option<u64>,
    last_key_edits: Vec<Vec<TextEdit>>,
}

impl DefaultModalEngine {
    /// Creates a new modal engine in CUA mode.
    pub const fn new() -> Self {
        Self {
            mode: KeymapMode::Cua,
            vim_sub: VimSubMode::Normal,
            helix_sub: HelixSubMode::Normal,
            count_buf: None,
            pending_op: None,
            pending_wait: PendingWait::None,
            selected_register: None,
            registers: BTreeMap::new(),
            marks: BTreeMap::new(),
            macros: BTreeMap::new(),
            recording_macro: None,
            last_macro: None,
            command_buf: String::new(),
            search_buf: String::new(),
            last_search: None,
            last_char_motion: None,
            dot_keys: Vec::new(),
            capture_dot: false,
            dot_replaying: false,
            macro_depth: 0,
            macro_steps_remaining: 0,
            timestamp_seq: 1,
            visual_anchor: None,
            last_key_edits: Vec::new(),
        }
    }

    /// Returns the active Vim sub-mode.
    pub const fn vim_sub_mode(&self) -> VimSubMode {
        self.vim_sub
    }

    /// Sets the Vim sub-mode and clears transient operator state.
    pub fn set_vim_sub_mode(&mut self, sub: VimSubMode) {
        self.vim_sub = sub;
        self.pending_op = None;
        self.pending_wait = PendingWait::None;
        self.count_buf = None;
    }

    /// Returns the active Helix sub-mode.
    pub const fn helix_sub_mode(&self) -> HelixSubMode {
        self.helix_sub
    }

    /// Sets the Helix sub-mode.
    pub fn set_helix_sub_mode(&mut self, sub: HelixSubMode) {
        self.helix_sub = sub;
        self.pending_op = None;
        self.pending_wait = PendingWait::None;
        self.count_buf = None;
    }

    /// Returns the active command-line (`:` or `/`) buffer text.
    pub fn command_buffer(&self) -> &str {
        if matches!(self.pending_wait, PendingWait::Search { .. }) {
            &self.search_buf
        } else {
            &self.command_buf
        }
    }

    /// Reads register `name` (`"` unnamed, `0` yank, `a`..`z` named, `+` clipboard).
    pub fn register(&self, name: char) -> Option<&ModalRegister> {
        self.registers.get(&name)
    }

    /// Reads mark byte offset for `name` (`a`..`z`).
    pub fn mark(&self, name: char) -> Option<u64> {
        self.marks.get(&name).copied()
    }

    /// Takes the edit batches that the last [`Self::handle_key`] call applied, in buffer order.
    ///
    /// Each batch uses the byte coordinates of the buffer before that batch.
    pub fn take_last_key_edits(&mut self) -> Vec<Vec<TextEdit>> {
        std::mem::take(&mut self.last_key_edits)
    }

    /// Returns `true` when recording a macro into a register.
    pub const fn is_recording_macro(&self) -> bool {
        self.recording_macro.is_some()
    }

    /// Returns `true` when IME input must be auto-suspended (`VER-SURF-36`).
    pub const fn ime_suspended(&self) -> bool {
        match self.mode {
            KeymapMode::Cua => false,
            KeymapMode::Vim => matches!(self.vim_sub, VimSubMode::Normal),
            KeymapMode::Helix => matches!(self.helix_sub, HelixSubMode::Normal),
        }
    }

    /// Returns the default leader chord for the active mode.
    pub const fn leader_key(&self) -> &'static str {
        match self.mode {
            KeymapMode::Cua => "Ctrl+K",
            KeymapMode::Vim | KeymapMode::Helix => "Space",
        }
    }

    /// Executes one keystroke against `buf`, `cursors`, and `history`.
    pub fn handle_key(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        // `@a` replay calls `handle_key` again; keep the log of the outer key.
        if self.macro_depth == 0 {
            self.last_key_edits.clear();
        }
        if self.mode == KeymapMode::Cua {
            return ModalOutcome::default();
        }
        // Record keystrokes when capturing a Vim macro (except terminating `q`).
        let is_stop_macro = self.recording_macro.is_some()
            && self.vim_sub == VimSubMode::Normal
            && matches!(self.pending_wait, PendingWait::None)
            && !key.ctrl
            && !key.alt
            && key.key == "q";
        if let Some(reg) = self.recording_macro
            && !is_stop_macro
            && self.macro_depth == 0
        {
            let slot = self.macros.entry(reg).or_default();
            if slot.len() < MAX_MACRO_KEYS {
                slot.push(key.clone());
            }
        }
        let outcome = match self.mode {
            KeymapMode::Vim => self.handle_vim_key(key, buf, cursors, history),
            KeymapMode::Helix => self.handle_helix_key(key, buf, cursors, history),
            KeymapMode::Cua => ModalOutcome::default(),
        };
        if self.capture_dot && !self.dot_replaying && self.mode == KeymapMode::Vim {
            if self.dot_keys.len() < MAX_MACRO_KEYS {
                self.dot_keys.push(key.clone());
            }
            if self.vim_sub == VimSubMode::Normal
                && self.pending_op.is_none()
                && matches!(self.pending_wait, PendingWait::None)
            {
                self.capture_dot = false;
            }
        }
        outcome
    }

    /// Convenience helper feeding a sequence of single-character plain keys (and `<Esc>`/`<CR>`).
    pub fn feed_keys(
        &mut self,
        keys: &[ModalKey],
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> Vec<ModalOutcome> {
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            out.push(self.handle_key(k, buf, cursors, history));
        }
        out
    }

    fn take_count(&mut self) -> usize {
        self.count_buf.take().unwrap_or(1).clamp(1, MAX_MODAL_COUNT)
    }

    fn clear_pending(&mut self) {
        self.count_buf = None;
        self.pending_op = None;
        self.pending_wait = PendingWait::None;
        self.selected_register = None;
    }

    fn next_ts(&mut self) -> u64 {
        self.timestamp_seq = self.timestamp_seq.saturating_add(1);
        self.timestamp_seq * 10
    }

    fn primary_char(cursors: &MultiCursorState, buf: &RopeBuffer) -> usize {
        let max_c = buf.len_chars().0 as usize;
        cursors
            .selections
            .get(cursors.primary)
            .map(|s| (s.head.0 as usize).min(max_c))
            .unwrap_or(0)
    }

    fn set_primary_char(cursors: &mut MultiCursorState, char_pos: usize, anchor: Option<usize>) {
        let head = CharOffset(char_pos as u64);
        let anc = CharOffset(anchor.unwrap_or(char_pos) as u64);
        if cursors.selections.is_empty() {
            cursors.selections.push(CursorSelection {
                anchor: anc,
                head,
                preferred_col: None,
            });
            cursors.primary = 0;
        } else {
            let idx = cursors.primary.min(cursors.selections.len() - 1);
            cursors.selections[idx] = CursorSelection {
                anchor: anc,
                head,
                preferred_col: None,
            };
        }
    }

    fn full_text(buf: &RopeBuffer) -> String {
        buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
            .unwrap_or_default()
    }

    fn store_register(&mut self, mut text: String, linewise: bool) {
        truncate_utf8_bytes(&mut text, MAX_REGISTER_BYTES);
        let reg = ModalRegister {
            text: text.clone(),
            linewise,
        };
        if let Some(name) = self.selected_register.take() {
            if name.is_ascii_uppercase() {
                let lower = name.to_ascii_lowercase();
                let entry = self.registers.entry(lower).or_default();
                let rem = MAX_REGISTER_BYTES.saturating_sub(entry.text.len());
                let keep = utf8_prefix_len(&text, rem);
                entry.text.push_str(&text[..keep]);
                entry.linewise = linewise;
            } else {
                self.registers.insert(name, reg.clone());
            }
        }
        self.registers.insert('"', reg.clone());
        self.registers.insert('0', reg);
    }

    fn read_active_register(&mut self) -> Option<ModalRegister> {
        let name = self.selected_register.take().unwrap_or('"');
        self.registers.get(&name).cloned()
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_text_edit(
        &mut self,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
        label: &str,
        byte_start: usize,
        byte_end: usize,
        replacement: &str,
        new_cursor_char: usize,
        coalesce: bool,
    ) -> bool {
        let before = cursors.clone();
        let after =
            MultiCursorState::new(CursorSelection::caret(CharOffset(new_cursor_char as u64)));
        let ts = self.next_ts();
        let edits = vec![TextEdit {
            range: ByteOffset(byte_start as u64)..ByteOffset(byte_end as u64),
            replacement: replacement.to_owned(),
        }];
        let logged = split_edits_by_line(buf, &edits);
        let ok = history
            .apply_and_record(buf, label, edits, before, after.clone(), ts, coalesce)
            .is_ok();
        if ok {
            *cursors = after;
            self.last_key_edits.push(logged);
        }
        ok
    }

    /// Undoes one transaction and logs its inverse edits in `last_key_edits`.
    fn undo_and_log(
        &mut self,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> bool {
        let logged = history
            .current_id()
            .and_then(|id| history.get(id))
            .map(|tx| split_edits_by_line(buf, &tx.inverse));
        let Some(restored) = history.undo(buf).ok().flatten() else {
            return false;
        };
        *cursors = restored;
        if let Some(edits) = logged {
            self.last_key_edits.push(edits);
        }
        true
    }

    /// Redoes one transaction and logs its forward edits in `last_key_edits`.
    fn redo_and_log(
        &mut self,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> bool {
        // `RopeBuffer` clones share the rope; the copy keeps the text before the redo.
        let prior = buf.clone();
        let Some(restored) = history.redo(buf).ok().flatten() else {
            return false;
        };
        *cursors = restored;
        if let Some(tx) = history.current_id().and_then(|id| history.get(id)) {
            self.last_key_edits
                .push(split_edits_by_line(&prior, &tx.forward));
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_operator_range(
        &mut self,
        op: PendingOp,
        start_b: usize,
        end_b: usize,
        linewise: bool,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        let text = Self::full_text(buf);
        let s = start_b.min(text.len());
        let e = end_b.min(text.len()).max(s);
        if !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }
        let target_slice = text[s..e].to_owned();
        let s_char = text[..s].chars().count();
        match op {
            PendingOp::Yank => {
                self.store_register(target_slice, linewise);
                Self::set_primary_char(cursors, s_char, None);
                ModalOutcome {
                    handled: true,
                    status_hint: Some("yanked".to_owned()),
                    ..Default::default()
                }
            }
            PendingOp::Delete => {
                self.store_register(target_slice, linewise);
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "vim.delete",
                    s,
                    e,
                    "",
                    s_char,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            PendingOp::Change => {
                self.store_register(target_slice, linewise);
                let dirty = if linewise {
                    let keep_nl = if e <= text.len() && text[s..e].ends_with('\n') {
                        "\n"
                    } else {
                        ""
                    };
                    self.apply_text_edit(
                        buf,
                        cursors,
                        history,
                        "vim.change",
                        s,
                        e,
                        keep_nl,
                        s_char,
                        false,
                    )
                } else {
                    self.apply_text_edit(
                        buf,
                        cursors,
                        history,
                        "vim.change",
                        s,
                        e,
                        "",
                        s_char,
                        false,
                    )
                };
                self.vim_sub = VimSubMode::Insert;
                self.helix_sub = HelixSubMode::Insert;
                ModalOutcome {
                    handled: true,
                    status_hint: Some("-- INSERT --".to_owned()),
                    ex_command: None,
                    dirty,
                }
            }
            PendingOp::Indent => {
                let indented = indent_lines(&target_slice, "    ");
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "vim.indent",
                    s,
                    e,
                    &indented,
                    s_char,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            PendingOp::Dedent => {
                let dedented = dedent_lines(&target_slice, 4);
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "vim.dedent",
                    s,
                    e,
                    &dedented,
                    s_char,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            PendingOp::Lowercase => {
                let lowered = target_slice.to_lowercase();
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "vim.lower",
                    s,
                    e,
                    &lowered,
                    s_char,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            PendingOp::Uppercase => {
                let upper = target_slice.to_uppercase();
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "vim.upper",
                    s,
                    e,
                    &upper,
                    s_char,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
        }
    }

    fn handle_vim_key(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        if self.vim_sub == VimSubMode::Insert {
            return self.handle_insert_key(key, buf, cursors, history, false);
        }
        if self.vim_sub == VimSubMode::Command {
            return self.handle_command_key(key, buf, cursors, history);
        }
        if matches!(self.pending_wait, PendingWait::Search { .. }) {
            return self.handle_search_input_key(key, buf, cursors);
        }
        if let PendingWait::None = self.pending_wait {
            // Fall through to normal / visual dispatch below.
        } else {
            return self.handle_vim_pending(key, buf, cursors, history);
        }

        // Ctrl combinations in Normal / Visual mode.
        if key.ctrl {
            match key.key.as_str() {
                "r" => {
                    let dirty = self.redo_and_log(buf, cursors, history);
                    self.clear_pending();
                    return ModalOutcome {
                        handled: true,
                        dirty,
                        ..Default::default()
                    };
                }
                "v" => {
                    let c = Self::primary_char(cursors, buf);
                    self.visual_anchor = Some(c as u64);
                    self.vim_sub = VimSubMode::VisualBlock;
                    self.clear_pending();
                    return ModalOutcome {
                        handled: true,
                        status_hint: Some("-- VISUAL BLOCK --".to_owned()),
                        ..Default::default()
                    };
                }
                _ => return ModalOutcome::default(),
            }
        }

        if key.key == "Escape" {
            self.clear_pending();
            self.visual_anchor = None;
            self.vim_sub = VimSubMode::Normal;
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }

        // Accumulate numeric count prefix (0 only continues an existing count).
        if key.key.len() == 1
            && let Some(d) = key.key.chars().next().and_then(|c| c.to_digit(10))
            && (d > 0 || self.count_buf.is_some())
        {
            let next = self
                .count_buf
                .unwrap_or(0)
                .saturating_mul(10)
                .saturating_add(d as usize)
                .min(MAX_MODAL_COUNT);
            self.count_buf = Some(next);
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }

        // Visual-mode operator shortcuts apply over active selection.
        if matches!(
            self.vim_sub,
            VimSubMode::Visual | VimSubMode::VisualLine | VimSubMode::VisualBlock
        ) && let Some(op) = match key.key.as_str() {
            "d" | "x" => Some(PendingOp::Delete),
            "c" => Some(PendingOp::Change),
            "y" => Some(PendingOp::Yank),
            ">" => Some(PendingOp::Indent),
            "<" => Some(PendingOp::Dedent),
            _ => None,
        } {
            let text = Self::full_text(buf);
            let linewise = self.vim_sub == VimSubMode::VisualLine;
            let (s_b, e_b) = visual_byte_bounds(
                &text,
                self.visual_anchor.unwrap_or(0) as usize,
                Self::primary_char(cursors, buf),
                linewise,
            );
            self.visual_anchor = None;
            self.vim_sub = VimSubMode::Normal;
            self.clear_pending();
            return self.apply_operator_range(op, s_b, e_b, linewise, buf, cursors, history);
        }

        // Doubled linewise operator (dd, cc, yy, >>, <<).
        if let Some(op) = self.pending_op {
            let is_doubled = matches!(
                (op, key.key.as_str()),
                (PendingOp::Delete, "d")
                    | (PendingOp::Change, "c")
                    | (PendingOp::Yank, "y")
                    | (PendingOp::Indent, ">")
                    | (PendingOp::Dedent, "<")
            );
            if is_doubled {
                let count = self.take_count();
                let text = Self::full_text(buf);
                let cur_line = char_to_line(&text, Self::primary_char(cursors, buf));
                let (s_b, e_b) = line_span_bytes(&text, cur_line, count);
                self.pending_op = None;
                if matches!(
                    op,
                    PendingOp::Delete | PendingOp::Change | PendingOp::Indent | PendingOp::Dedent
                ) && !self.dot_replaying
                {
                    self.dot_keys = vec![
                        ModalKey::plain(key.key.clone()),
                        ModalKey::plain(key.key.clone()),
                    ];
                }
                return self.apply_operator_range(op, s_b, e_b, true, buf, cursors, history);
            }
            if key.key == "i" || key.key == "a" {
                self.pending_wait = PendingWait::TextObj {
                    around: key.key == "a",
                };
                return ModalOutcome {
                    handled: true,
                    ..Default::default()
                };
            }
        }

        match key.key.as_str() {
            "h" | "j" | "k" | "l" | "w" | "W" | "b" | "B" | "e" | "E" | "0" | "^" | "$" | "G"
            | "%" | "{" | "}" | "n" | "N" | "*" | "#" | ";" | "," => {
                // Bare `G` means the last line; pass 0 so it stays distinct from `1G`.
                let count = if key.key == "G" && self.count_buf.is_none() {
                    0
                } else {
                    self.take_count()
                };
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                let (target, inclusive) = self.compute_vim_motion(&key.key, count, &text, cur, buf);
                if let Some(op) = self.pending_op.take() {
                    let (a, b) = if target >= cur {
                        (
                            cur,
                            target + usize::from(inclusive && target < text.chars().count()),
                        )
                    } else {
                        (target, cur)
                    };
                    let sb = char_to_byte(&text, a);
                    let eb = char_to_byte(&text, b);
                    let linewise = matches!(key.key.as_str(), "j" | "k" | "G" | "{" | "}");
                    if linewise {
                        let sl = char_to_line(&text, a);
                        // `j`, `k`, and `G` land inside the end line, so `b` names that
                        // line even at column `0`. `{` and `}` stay exclusive: a target
                        // at column `0` ends the span on the line before it.
                        let end_pos = if matches!(key.key.as_str(), "{" | "}") {
                            b.saturating_sub(1).max(a)
                        } else {
                            b
                        };
                        let el = char_to_line(&text, end_pos);
                        let (ls, le) = line_span_bytes(&text, sl, el.saturating_sub(sl) + 1);
                        return self.apply_operator_range(op, ls, le, true, buf, cursors, history);
                    }
                    return self.apply_operator_range(op, sb, eb, false, buf, cursors, history);
                }
                let anchor = self.visual_anchor.map(|a| a as usize);
                Self::set_primary_char(cursors, target, anchor);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "g" => {
                self.pending_wait = PendingWait::PrefixG;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "f" => {
                self.pending_wait = PendingWait::CharMotion(PendingCharMotion::FindFwd);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "F" => {
                self.pending_wait = PendingWait::CharMotion(PendingCharMotion::FindBack);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "t" => {
                self.pending_wait = PendingWait::CharMotion(PendingCharMotion::TillFwd);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "T" => {
                self.pending_wait = PendingWait::CharMotion(PendingCharMotion::TillBack);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "d" => {
                self.pending_op = Some(PendingOp::Delete);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "c" => {
                self.pending_op = Some(PendingOp::Change);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "y" => {
                self.pending_op = Some(PendingOp::Yank);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            ">" => {
                self.pending_op = Some(PendingOp::Indent);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "<" => {
                self.pending_op = Some(PendingOp::Dedent);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "D" => {
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                let end = line_end_char(&text, cur);
                let sb = char_to_byte(&text, cur);
                let eb = char_to_byte(&text, end);
                self.clear_pending();
                self.apply_operator_range(PendingOp::Delete, sb, eb, false, buf, cursors, history)
            }
            "C" => {
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                let end = line_end_char(&text, cur);
                let sb = char_to_byte(&text, cur);
                let eb = char_to_byte(&text, end);
                self.clear_pending();
                self.apply_operator_range(PendingOp::Change, sb, eb, false, buf, cursors, history)
            }
            "Y" => {
                let count = self.take_count();
                let text = Self::full_text(buf);
                let line = char_to_line(&text, Self::primary_char(cursors, buf));
                let (sb, eb) = line_span_bytes(&text, line, count);
                self.apply_operator_range(PendingOp::Yank, sb, eb, true, buf, cursors, history)
            }
            "x" | "X" => {
                let count = self.take_count();
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                let total = text.chars().count();
                let (a, b) = if key.key == "x" {
                    (cur, cur.saturating_add(count).min(total))
                } else {
                    (cur.saturating_sub(count), cur)
                };
                let sb = char_to_byte(&text, a);
                let eb = char_to_byte(&text, b);
                if !self.dot_replaying {
                    self.dot_keys = vec![ModalKey::plain(key.key.clone())];
                }
                self.apply_operator_range(PendingOp::Delete, sb, eb, false, buf, cursors, history)
            }
            "r" => {
                self.pending_wait = PendingWait::ReplaceChar;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "J" => {
                let text = Self::full_text(buf);
                let line = char_to_line(&text, Self::primary_char(cursors, buf));
                let lines: Vec<&str> = text.split('\n').collect();
                if line + 1 < lines.len() {
                    let nl_byte = line_start_byte(&text, line + 1).saturating_sub(1);
                    let next_ws = lines[line + 1]
                        .bytes()
                        .take_while(|b| *b == b' ' || *b == b'\t')
                        .count();
                    let cur_char = text[..nl_byte].chars().count();
                    let dirty = self.apply_text_edit(
                        buf,
                        cursors,
                        history,
                        "vim.join",
                        nl_byte,
                        nl_byte + 1 + next_ws,
                        " ",
                        cur_char,
                        false,
                    );
                    return ModalOutcome {
                        handled: true,
                        dirty,
                        ..Default::default()
                    };
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "p" | "P" => {
                let after = key.key == "p";
                self.clear_pending();
                let Some(reg) = self.read_active_register() else {
                    return ModalOutcome {
                        handled: true,
                        ..Default::default()
                    };
                };
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                let insert_byte = if reg.linewise {
                    let line = char_to_line(&text, cur);
                    if after {
                        line_end_byte_with_nl(&text, line)
                    } else {
                        line_start_byte(&text, line)
                    }
                } else {
                    let total = text.chars().count();
                    let c = if after { (cur + 1).min(total) } else { cur };
                    char_to_byte(&text, c)
                };
                // Like `o`: below a last line with no final newline, open the line first.
                let open_line =
                    reg.linewise && after && insert_byte == text.len() && !text.ends_with('\n');
                // The new line break reuses the register line ending (`\r\n` or `\n`).
                let (payload, open_chars) = if open_line {
                    match reg.text.strip_suffix("\r\n") {
                        Some(body) => (format!("\r\n{body}"), 2),
                        None => (
                            format!("\n{}", reg.text.strip_suffix('\n').unwrap_or(&reg.text)),
                            1,
                        ),
                    }
                } else if reg.linewise && !reg.text.ends_with('\n') {
                    (format!("{}\n", reg.text), 0)
                } else {
                    (reg.text.clone(), 0)
                };
                let insert_char = text[..insert_byte.min(text.len())].chars().count() + open_chars;
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "vim.paste",
                    insert_byte,
                    insert_byte,
                    &payload,
                    insert_char,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            "u" => {
                self.clear_pending();
                let dirty = self.undo_and_log(buf, cursors, history);
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            "i" | "I" | "a" | "A" | "o" | "O" => {
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                let total = text.chars().count();
                let mut dirty = false;
                if !self.dot_replaying {
                    self.dot_keys = vec![ModalKey::plain(key.key.clone())];
                    self.capture_dot = true;
                }
                match key.key.as_str() {
                    "i" => {}
                    "I" => Self::set_primary_char(cursors, first_non_ws_char(&text, cur), None),
                    "a" => Self::set_primary_char(cursors, (cur + 1).min(total), None),
                    "A" => Self::set_primary_char(cursors, line_end_char(&text, cur), None),
                    "o" => {
                        let line = char_to_line(&text, cur);
                        let pos = line_end_byte_with_nl(&text, line);
                        let prefix = if pos == text.len() && !text.ends_with('\n') {
                            "\n"
                        } else {
                            ""
                        };
                        let payload = format!("{prefix}\n");
                        let c_pos = text[..pos].chars().count() + prefix.len();
                        dirty = self.apply_text_edit(
                            buf,
                            cursors,
                            history,
                            "vim.open_below",
                            pos,
                            pos,
                            &payload,
                            c_pos,
                            false,
                        );
                    }
                    "O" => {
                        let line = char_to_line(&text, cur);
                        let pos = line_start_byte(&text, line);
                        let c_pos = text[..pos].chars().count();
                        dirty = self.apply_text_edit(
                            buf,
                            cursors,
                            history,
                            "vim.open_above",
                            pos,
                            pos,
                            "\n",
                            c_pos,
                            false,
                        );
                    }
                    _ => {}
                }
                self.vim_sub = VimSubMode::Insert;
                self.pending_op = None;
                self.count_buf = None;
                ModalOutcome {
                    handled: true,
                    status_hint: Some("-- INSERT --".to_owned()),
                    ex_command: None,
                    dirty,
                }
            }
            "v" => {
                self.visual_anchor = Some(Self::primary_char(cursors, buf) as u64);
                self.vim_sub = VimSubMode::Visual;
                self.clear_pending();
                ModalOutcome {
                    handled: true,
                    status_hint: Some("-- VISUAL --".to_owned()),
                    ..Default::default()
                }
            }
            "V" => {
                self.visual_anchor = Some(Self::primary_char(cursors, buf) as u64);
                self.vim_sub = VimSubMode::VisualLine;
                self.clear_pending();
                ModalOutcome {
                    handled: true,
                    status_hint: Some("-- VISUAL LINE --".to_owned()),
                    ..Default::default()
                }
            }
            "\"" => {
                self.pending_wait = PendingWait::Register;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "m" => {
                self.pending_wait = PendingWait::MarkSet;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "'" => {
                self.pending_wait = PendingWait::MarkJump { exact: false };
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "`" => {
                self.pending_wait = PendingWait::MarkJump { exact: true };
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "q" => {
                if let Some(reg) = self.recording_macro.take() {
                    return ModalOutcome {
                        handled: true,
                        status_hint: Some(format!("recorded @{reg}")),
                        ..Default::default()
                    };
                }
                self.pending_wait = PendingWait::MacroRecord;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "@" => {
                self.pending_wait = PendingWait::MacroPlay;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "." => {
                if self.dot_replaying || self.dot_keys.is_empty() {
                    return ModalOutcome {
                        handled: true,
                        ..Default::default()
                    };
                }
                let saved = self.dot_keys.clone();
                self.dot_replaying = true;
                let mut dirty = false;
                for k in &saved {
                    dirty |= self.handle_vim_key(k, buf, cursors, history).dirty;
                }
                self.dot_replaying = false;
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            ":" => {
                self.command_buf.clear();
                self.vim_sub = VimSubMode::Command;
                self.clear_pending();
                ModalOutcome {
                    handled: true,
                    status_hint: Some(":".to_owned()),
                    ..Default::default()
                }
            }
            "/" => {
                self.search_buf.clear();
                self.pending_wait = PendingWait::Search { forward: true };
                ModalOutcome {
                    handled: true,
                    status_hint: Some("/".to_owned()),
                    ..Default::default()
                }
            }
            "?" => {
                self.search_buf.clear();
                self.pending_wait = PendingWait::Search { forward: false };
                ModalOutcome {
                    handled: true,
                    status_hint: Some("?".to_owned()),
                    ..Default::default()
                }
            }
            _ => ModalOutcome::default(),
        }
    }

    fn handle_vim_pending(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        if key.key == "Escape" {
            self.clear_pending();
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }
        let wait = self.pending_wait;
        self.pending_wait = PendingWait::None;
        match wait {
            PendingWait::Register => {
                if let Some(ch) = key.key.chars().next()
                    && key.key.chars().count() == 1
                {
                    self.selected_register = Some(ch);
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::MarkSet => {
                if let Some(ch) = key.key.chars().next()
                    && ch.is_ascii_lowercase()
                {
                    let c = Self::primary_char(cursors, buf) as u64;
                    self.marks.insert(ch, c);
                    return ModalOutcome {
                        handled: true,
                        status_hint: Some(format!("mark '{ch} set")),
                        ..Default::default()
                    };
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::MarkJump { exact } => {
                if let Some(ch) = key.key.chars().next()
                    && let Some(&pos) = self.marks.get(&ch)
                {
                    let text = Self::full_text(buf);
                    let target = if exact {
                        (pos as usize).min(text.chars().count())
                    } else {
                        first_non_ws_char(&text, pos as usize)
                    };
                    Self::set_primary_char(cursors, target, self.visual_anchor.map(|a| a as usize));
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::MacroRecord => {
                if let Some(ch) = key.key.chars().next()
                    && ch.is_ascii_lowercase()
                {
                    self.macros.insert(ch, Vec::new());
                    self.recording_macro = Some(ch);
                    return ModalOutcome {
                        handled: true,
                        status_hint: Some(format!("recording @{ch}")),
                        ..Default::default()
                    };
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::MacroPlay => {
                let target = key.key.chars().next().and_then(|c| {
                    if c == '@' {
                        self.last_macro
                    } else if c.is_ascii_lowercase() {
                        Some(c)
                    } else {
                        None
                    }
                });
                if let Some(reg) = target
                    && self.macro_depth < MAX_MACRO_DEPTH
                    && let Some(seq) = self.macros.get(&reg).cloned()
                {
                    let count = self.take_count();
                    self.last_macro = Some(reg);
                    if self.macro_depth == 0 {
                        self.macro_steps_remaining = MAX_MACRO_REPLAY_STEPS;
                    }
                    self.macro_depth += 1;
                    let mut dirty = false;
                    for _ in 0..count {
                        if self.macro_steps_remaining == 0 {
                            break;
                        }
                        for k in &seq {
                            if self.macro_steps_remaining == 0 {
                                break;
                            }
                            self.macro_steps_remaining -= 1;
                            dirty |= self.handle_key(k, buf, cursors, history).dirty;
                        }
                    }
                    self.macro_depth -= 1;
                    if self.macro_depth == 0 {
                        self.macro_steps_remaining = 0;
                    }
                    return ModalOutcome {
                        handled: true,
                        dirty,
                        ..Default::default()
                    };
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::ReplaceChar => {
                if key.key.chars().count() == 1 {
                    let text = Self::full_text(buf);
                    let cur = Self::primary_char(cursors, buf);
                    let total = text.chars().count();
                    if cur < total {
                        let sb = char_to_byte(&text, cur);
                        let eb = char_to_byte(&text, cur + 1);
                        let dirty = self.apply_text_edit(
                            buf,
                            cursors,
                            history,
                            "vim.replace",
                            sb,
                            eb,
                            &key.key,
                            cur,
                            false,
                        );
                        return ModalOutcome {
                            handled: true,
                            dirty,
                            ..Default::default()
                        };
                    }
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::CharMotion(kind) => {
                if let Some(ch) = key.key.chars().next()
                    && key.key.chars().count() == 1
                {
                    self.last_char_motion = Some((kind, ch));
                    let count = self.take_count();
                    let text = Self::full_text(buf);
                    let cur = Self::primary_char(cursors, buf);
                    if let Some(target) = find_char_motion(&text, cur, kind, ch, count) {
                        if let Some(op) = self.pending_op.take() {
                            let (a, b) = if target >= cur {
                                (cur, target + 1)
                            } else {
                                (target, cur)
                            };
                            let sb = char_to_byte(&text, a);
                            let eb = char_to_byte(&text, b);
                            return self
                                .apply_operator_range(op, sb, eb, false, buf, cursors, history);
                        }
                        Self::set_primary_char(
                            cursors,
                            target,
                            self.visual_anchor.map(|a| a as usize),
                        );
                    }
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::TextObj { around } => {
                if let Some(ch) = key.key.chars().next()
                    && let Some(op) = self.pending_op.take()
                {
                    let text = Self::full_text(buf);
                    let cur = Self::primary_char(cursors, buf);
                    if let Some((sb, eb)) = find_text_object(&text, cur, ch, around) {
                        return self.apply_operator_range(op, sb, eb, false, buf, cursors, history);
                    }
                }
                self.pending_op = None;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            PendingWait::PrefixG => {
                let text = Self::full_text(buf);
                let cur = Self::primary_char(cursors, buf);
                match key.key.as_str() {
                    "g" => {
                        let line = self.count_buf.take().unwrap_or(1).saturating_sub(1);
                        let target = line_start_char(&text, line);
                        if let Some(op) = self.pending_op.take() {
                            let sl = char_to_line(&text, cur).min(line);
                            let el = char_to_line(&text, cur).max(line);
                            let (sb, eb) = line_span_bytes(&text, sl, el - sl + 1);
                            return self
                                .apply_operator_range(op, sb, eb, true, buf, cursors, history);
                        }
                        Self::set_primary_char(
                            cursors,
                            target,
                            self.visual_anchor.map(|a| a as usize),
                        );
                        ModalOutcome {
                            handled: true,
                            ..Default::default()
                        }
                    }
                    "u" => {
                        self.pending_op = Some(PendingOp::Lowercase);
                        ModalOutcome {
                            handled: true,
                            ..Default::default()
                        }
                    }
                    "U" => {
                        self.pending_op = Some(PendingOp::Uppercase);
                        ModalOutcome {
                            handled: true,
                            ..Default::default()
                        }
                    }
                    _ => {
                        self.pending_op = None;
                        ModalOutcome {
                            handled: true,
                            ..Default::default()
                        }
                    }
                }
            }
            PendingWait::None | PendingWait::Search { .. } => ModalOutcome::default(),
        }
    }

    fn handle_insert_key(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
        is_helix: bool,
    ) -> ModalOutcome {
        if key.key == "Escape" {
            if is_helix {
                self.helix_sub = HelixSubMode::Normal;
            } else {
                self.vim_sub = VimSubMode::Normal;
                let cur = Self::primary_char(cursors, buf);
                if cur > 0 {
                    Self::set_primary_char(cursors, cur - 1, None);
                }
            }
            history.flush_group();
            return ModalOutcome {
                handled: true,
                status_hint: Some("-- NORMAL --".to_owned()),
                ..Default::default()
            };
        }
        if key.ctrl {
            return ModalOutcome::default();
        }
        let text = Self::full_text(buf);
        let cur = Self::primary_char(cursors, buf);
        match key.key.as_str() {
            "Backspace" => {
                if cur == 0 {
                    return ModalOutcome {
                        handled: true,
                        ..Default::default()
                    };
                }
                let sb = char_to_byte(&text, cur - 1);
                let eb = char_to_byte(&text, cur);
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "insert.bs",
                    sb,
                    eb,
                    "",
                    cur - 1,
                    true,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            "Enter" => {
                let b = char_to_byte(&text, cur);
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "insert.nl",
                    b,
                    b,
                    "\n",
                    cur + 1,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            "Tab" => {
                let b = char_to_byte(&text, cur);
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "insert.tab",
                    b,
                    b,
                    "    ",
                    cur + 4,
                    false,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            s if s.chars().count() == 1 => {
                let b = char_to_byte(&text, cur);
                let dirty = self.apply_text_edit(
                    buf,
                    cursors,
                    history,
                    "insert.char",
                    b,
                    b,
                    s,
                    cur + 1,
                    true,
                );
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            _ => ModalOutcome::default(),
        }
    }

    fn handle_command_key(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        match key.key.as_str() {
            "Escape" => {
                self.command_buf.clear();
                self.vim_sub = VimSubMode::Normal;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "Backspace" => {
                self.command_buf.pop();
                if self.command_buf.is_empty() {
                    self.vim_sub = VimSubMode::Normal;
                }
                ModalOutcome {
                    handled: true,
                    status_hint: Some(format!(":{}", self.command_buf)),
                    ..Default::default()
                }
            }
            "Enter" => {
                let cmd = self.command_buf.trim().to_owned();
                self.command_buf.clear();
                self.vim_sub = VimSubMode::Normal;
                self.exec_ex_command(&cmd, buf, cursors, history)
            }
            s if s.chars().count() == 1 => {
                if self.command_buf.len().saturating_add(s.len()) <= MAX_MODAL_CMD_BYTES {
                    self.command_buf.push_str(s);
                }
                ModalOutcome {
                    handled: true,
                    status_hint: Some(format!(":{}", self.command_buf)),
                    ..Default::default()
                }
            }
            _ => ModalOutcome {
                handled: true,
                ..Default::default()
            },
        }
    }

    fn exec_ex_command(
        &mut self,
        cmd: &str,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        if let Ok(line_no) = cmd.parse::<usize>() {
            let text = Self::full_text(buf);
            let target = line_start_char(&text, line_no.saturating_sub(1));
            Self::set_primary_char(cursors, target, None);
            return ModalOutcome {
                handled: true,
                status_hint: Some(format!("line {line_no}")),
                ..Default::default()
            };
        }
        if let Some(sub) = cmd.strip_prefix("%s/").or_else(|| cmd.strip_prefix("s/")) {
            let all_lines = cmd.starts_with("%s/");
            let parts: Vec<&str> = sub.split('/').collect();
            if parts.len() >= 2 {
                let pat = parts[0];
                let rep = parts[1];
                let global = parts.get(2).is_some_and(|f| f.contains('g'));
                if !pat.is_empty() {
                    let text = Self::full_text(buf);
                    let cur = Self::primary_char(cursors, buf);
                    let (sb, eb) = if all_lines {
                        (0, text.len())
                    } else {
                        let line = char_to_line(&text, cur);
                        line_span_bytes(&text, line, 1)
                    };
                    let slice = &text[sb..eb];
                    let count = if global {
                        slice.matches(pat).count()
                    } else {
                        usize::from(slice.contains(pat))
                    };
                    let estimated = if rep.len() >= pat.len() {
                        slice
                            .len()
                            .saturating_add(count.saturating_mul(rep.len() - pat.len()))
                    } else {
                        slice
                            .len()
                            .saturating_sub(count.saturating_mul(pat.len() - rep.len()))
                    };
                    if estimated > MAX_EX_SUBST_BYTES {
                        return ModalOutcome {
                            handled: true,
                            status_hint: Some(format!(
                                "substitution exceeds {MAX_EX_SUBST_BYTES} bytes"
                            )),
                            ex_command: None,
                            dirty: false,
                        };
                    }
                    let replaced = if global {
                        slice.replace(pat, rep)
                    } else {
                        slice.replacen(pat, rep, 1)
                    };
                    if replaced != slice {
                        let c_pos = text[..sb].chars().count();
                        let dirty = self.apply_text_edit(
                            buf,
                            cursors,
                            history,
                            "vim.substitute",
                            sb,
                            eb,
                            &replaced,
                            c_pos,
                            false,
                        );
                        return ModalOutcome {
                            handled: true,
                            status_hint: Some(format!("substituted '{pat}'")),
                            ex_command: None,
                            dirty,
                        };
                    }
                }
            }
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }
        ModalOutcome {
            handled: true,
            ex_command: Some(cmd.to_owned()),
            status_hint: Some(format!(":{cmd}")),
            ..Default::default()
        }
    }

    fn handle_search_input_key(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
    ) -> ModalOutcome {
        let forward = matches!(self.pending_wait, PendingWait::Search { forward: true });
        match key.key.as_str() {
            "Escape" => {
                self.pending_wait = PendingWait::None;
                self.search_buf.clear();
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "Backspace" => {
                self.search_buf.pop();
                ModalOutcome {
                    handled: true,
                    status_hint: Some(format!(
                        "{}{}",
                        if forward { "/" } else { "?" },
                        self.search_buf
                    )),
                    ..Default::default()
                }
            }
            "Enter" => {
                let pat = std::mem::take(&mut self.search_buf);
                self.pending_wait = PendingWait::None;
                if !pat.is_empty() {
                    self.last_search = Some((pat.clone(), forward));
                    let text = Self::full_text(buf);
                    let cur = Self::primary_char(cursors, buf);
                    if let Some(pos) = search_buffer_char(&text, cur, &pat, forward) {
                        Self::set_primary_char(cursors, pos, None);
                    }
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            s if s.chars().count() == 1 => {
                if self.search_buf.len().saturating_add(s.len()) <= MAX_MODAL_CMD_BYTES {
                    self.search_buf.push_str(s);
                }
                ModalOutcome {
                    handled: true,
                    status_hint: Some(format!(
                        "{}{}",
                        if forward { "/" } else { "?" },
                        self.search_buf
                    )),
                    ..Default::default()
                }
            }
            _ => ModalOutcome {
                handled: true,
                ..Default::default()
            },
        }
    }

    fn compute_vim_motion(
        &self,
        motion: &str,
        count: usize,
        text: &str,
        cur: usize,
        buf: &RopeBuffer,
    ) -> (usize, bool) {
        let chars: Vec<char> = text.chars().collect();
        let total = chars.len();
        let max_idx = total.saturating_sub(1);
        match motion {
            "h" => (cur.saturating_sub(count), false),
            "l" => (cur.saturating_add(count).min(max_idx), false),
            "j" => (move_vertical_char(text, cur, count as isize), false),
            "k" => (move_vertical_char(text, cur, -(count as isize)), false),
            "0" => (line_start_char(text, char_to_line(text, cur)), false),
            "^" => (first_non_ws_char(text, cur), false),
            // `line_end_char` returns the `\n` index; an exclusive end keeps the newline.
            "$" => (line_end_char(text, cur), false),
            "G" => {
                let last_line = vim_line_count(text).saturating_sub(1);
                let target_line = if count == 0 {
                    last_line
                } else {
                    (count - 1).min(last_line)
                };
                (line_start_char(text, target_line), false)
            }
            "w" | "W" => {
                let end = move_word_forward(&chars, cur, count, motion == "W");
                // An operator uses this as an exclusive end, so only clamp plain cursor moves.
                let target = if self.pending_op.is_some() {
                    end
                } else {
                    end.min(max_idx)
                };
                (target, false)
            }
            "b" => (move_word_back(&chars, cur, count, false), false),
            "B" => (move_word_back(&chars, cur, count, true), false),
            "e" => (move_word_end(&chars, cur, count, false), true),
            "E" => (move_word_end(&chars, cur, count, true), true),
            "%" => {
                let b = char_to_byte(text, cur);
                if let Some(matched) = find_matching_bracket(buf, ByteOffset(b as u64)) {
                    let pos = text[..(matched.0 as usize).min(text.len())].chars().count();
                    (pos, true)
                } else {
                    (cur, false)
                }
            }
            "{" => (move_paragraph(text, cur, false, count), false),
            "}" => (move_paragraph(text, cur, true, count), false),
            "n" | "N" => {
                if let Some((ref pat, fwd)) = self.last_search {
                    let dir = if motion == "n" { fwd } else { !fwd };
                    (
                        search_buffer_char(text, cur, pat, dir).unwrap_or(cur),
                        false,
                    )
                } else {
                    (cur, false)
                }
            }
            "*" | "#" => {
                let word = word_under_cursor(&chars, cur);
                if !word.is_empty() {
                    let fwd = motion == "*";
                    (
                        search_buffer_char(text, cur, &word, fwd).unwrap_or(cur),
                        false,
                    )
                } else {
                    (cur, false)
                }
            }
            ";" | "," => {
                if let Some((kind, ch)) = self.last_char_motion {
                    let eff = if motion == ";" {
                        kind
                    } else {
                        invert_char_motion(kind)
                    };
                    (
                        find_char_motion(text, cur, eff, ch, count).unwrap_or(cur),
                        true,
                    )
                } else {
                    (cur, false)
                }
            }
            _ => (cur, false),
        }
    }

    fn handle_helix_key(
        &mut self,
        key: &ModalKey,
        buf: &mut RopeBuffer,
        cursors: &mut MultiCursorState,
        history: &mut UndoTree,
    ) -> ModalOutcome {
        if self.helix_sub == HelixSubMode::Insert {
            return self.handle_insert_key(key, buf, cursors, history, true);
        }
        if key.key == "Escape" {
            self.helix_sub = HelixSubMode::Normal;
            self.clear_pending();
            let c = Self::primary_char(cursors, buf);
            Self::set_primary_char(cursors, c, Some(c));
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }
        if self.helix_sub == HelixSubMode::Goto {
            self.helix_sub = HelixSubMode::Normal;
            let text = Self::full_text(buf);
            let cur = Self::primary_char(cursors, buf);
            let target = match key.key.as_str() {
                "g" => 0,
                "e" => line_start_char(&text, text.split('\n').count().saturating_sub(1)),
                "h" => line_start_char(&text, char_to_line(&text, cur)),
                "l" => line_end_char(&text, cur),
                _ => cur,
            };
            Self::set_primary_char(cursors, target, None);
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }
        if self.helix_sub == HelixSubMode::Match {
            let text = Self::full_text(buf);
            let cur = Self::primary_char(cursors, buf);
            if key.key == "m" {
                self.helix_sub = HelixSubMode::Normal;
                let b = char_to_byte(&text, cur);
                if let Some(m) = find_matching_bracket(buf, ByteOffset(b as u64)) {
                    let pos = text[..(m.0 as usize).min(text.len())].chars().count();
                    Self::set_primary_char(cursors, pos, None);
                }
                return ModalOutcome {
                    handled: true,
                    ..Default::default()
                };
            }
            if key.key == "i" || key.key == "a" {
                self.pending_wait = PendingWait::TextObj {
                    around: key.key == "a",
                };
                return ModalOutcome {
                    handled: true,
                    ..Default::default()
                };
            }
            if let PendingWait::TextObj { around } = self.pending_wait
                && let Some(ch) = key.key.chars().next()
            {
                self.pending_wait = PendingWait::None;
                self.helix_sub = HelixSubMode::Normal;
                if let Some((sb, eb)) = find_text_object(&text, cur, ch, around) {
                    let sc = text[..sb].chars().count();
                    let ec = text[..eb].chars().count();
                    Self::set_primary_char(cursors, ec, Some(sc));
                }
                return ModalOutcome {
                    handled: true,
                    ..Default::default()
                };
            }
            self.helix_sub = HelixSubMode::Normal;
            return ModalOutcome {
                handled: true,
                ..Default::default()
            };
        }

        let extending = self.helix_sub == HelixSubMode::Select;
        let sel = cursors
            .selections
            .get(cursors.primary)
            .copied()
            .unwrap_or_else(|| CursorSelection::caret(CharOffset(0)));
        let text = Self::full_text(buf);
        let cur = (sel.head.0 as usize).min(text.chars().count());
        let anchor = if extending {
            Some(sel.anchor.0 as usize)
        } else {
            None
        };

        match key.key.as_str() {
            "h" | "j" | "k" | "l" | "w" | "b" | "e" => {
                let (target, _) = self.compute_vim_motion(&key.key, 1, &text, cur, buf);
                Self::set_primary_char(cursors, target, anchor);
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "v" => {
                self.helix_sub = if extending {
                    HelixSubMode::Normal
                } else {
                    HelixSubMode::Select
                };
                ModalOutcome {
                    handled: true,
                    status_hint: Some(
                        if extending {
                            "-- NORMAL --"
                        } else {
                            "-- SELECT --"
                        }
                        .to_owned(),
                    ),
                    ..Default::default()
                }
            }
            "x" => {
                let line = char_to_line(&text, cur);
                let (sb, eb) = line_span_bytes(&text, line, 1);
                let sc = text[..sb].chars().count();
                let ec = text[..eb].chars().count();
                Self::set_primary_char(cursors, ec, Some(sc));
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "%" => {
                Self::set_primary_char(cursors, text.chars().count(), Some(0));
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "d" | "c" | "y" => {
                let (sc, ec) = sel.ordered();
                let sb = char_to_byte(&text, sc.0 as usize);
                let eb = if sc == ec {
                    char_to_byte(&text, (ec.0 as usize + 1).min(text.chars().count()))
                } else {
                    char_to_byte(&text, ec.0 as usize)
                };
                let op = match key.key.as_str() {
                    "d" => PendingOp::Delete,
                    "c" => PendingOp::Change,
                    _ => PendingOp::Yank,
                };
                let linewise = sb == line_start_byte(&text, char_to_line(&text, sc.0 as usize))
                    && text[sb..eb].ends_with('\n');
                let out = self.apply_operator_range(op, sb, eb, linewise, buf, cursors, history);
                if key.key != "c" {
                    self.helix_sub = HelixSubMode::Normal;
                }
                out
            }
            "p" => {
                if let Some(reg) = self.read_active_register() {
                    let b = char_to_byte(&text, cur);
                    let dirty = self.apply_text_edit(
                        buf,
                        cursors,
                        history,
                        "helix.paste",
                        b,
                        b,
                        &reg.text,
                        cur,
                        false,
                    );
                    return ModalOutcome {
                        handled: true,
                        dirty,
                        ..Default::default()
                    };
                }
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "i" => {
                self.helix_sub = HelixSubMode::Insert;
                ModalOutcome {
                    handled: true,
                    status_hint: Some("-- INSERT --".to_owned()),
                    ..Default::default()
                }
            }
            "a" => {
                Self::set_primary_char(cursors, (cur + 1).min(text.chars().count()), None);
                self.helix_sub = HelixSubMode::Insert;
                ModalOutcome {
                    handled: true,
                    status_hint: Some("-- INSERT --".to_owned()),
                    ..Default::default()
                }
            }
            "g" => {
                self.helix_sub = HelixSubMode::Goto;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "m" => {
                self.helix_sub = HelixSubMode::Match;
                ModalOutcome {
                    handled: true,
                    ..Default::default()
                }
            }
            "u" => {
                let dirty = self.undo_and_log(buf, cursors, history);
                ModalOutcome {
                    handled: true,
                    dirty,
                    ..Default::default()
                }
            }
            _ => ModalOutcome::default(),
        }
    }
}

const JUMP_ALPHABET: &[char] = &[
    'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'q', 'w', 'e', 'r',
];

impl ModalEngine for DefaultModalEngine {
    fn mode(&self) -> KeymapMode {
        self.mode
    }

    fn set_mode(&mut self, mode: KeymapMode) {
        self.mode = mode;
        self.clear_pending();
        self.visual_anchor = None;
        if mode == KeymapMode::Vim {
            self.vim_sub = VimSubMode::Normal;
        } else if mode == KeymapMode::Helix {
            self.helix_sub = HelixSubMode::Normal;
        }
    }

    fn leader_hud(&self, prefix: &str) -> Vec<LeaderHudEntry> {
        let trimmed = prefix.trim();
        let all = [
            LeaderHudEntry {
                chord: "f".into(),
                label: "Find file".into(),
                command_id: "goto.file".into(),
                is_group: false,
            },
            LeaderHudEntry {
                chord: "w m".into(),
                label: "Toggle IDE mode".into(),
                command_id: "surface.morph".into(),
                is_group: false,
            },
            LeaderHudEntry {
                chord: "w".into(),
                label: "Workspace".into(),
                command_id: "group.workspace".into(),
                is_group: true,
            },
            LeaderHudEntry {
                chord: "g".into(),
                label: "Goto".into(),
                command_id: "group.goto".into(),
                is_group: true,
            },
        ];
        if trimmed.is_empty() {
            return all.into_iter().filter(|e| !e.chord.contains(' ')).collect();
        }
        all.into_iter()
            .filter(|e| {
                e.chord
                    .strip_prefix(trimmed)
                    .is_some_and(|rest| rest.starts_with(' '))
            })
            .collect()
    }

    fn jump_labels(&self, count: usize) -> Vec<String> {
        if count == 0 {
            return Vec::new();
        }
        let base = JUMP_ALPHABET.len();
        if count <= base {
            return JUMP_ALPHABET
                .iter()
                .take(count)
                .map(|c| c.to_string())
                .collect();
        }
        let mut out = Vec::with_capacity(count);
        'outer: for &a in JUMP_ALPHABET {
            for &b in JUMP_ALPHABET {
                let mut s = String::with_capacity(2);
                s.push(a);
                s.push(b);
                out.push(s);
                if out.len() == count {
                    break 'outer;
                }
            }
        }
        out
    }
}

// --- Coordinate & motion helpers ---

fn char_to_byte(text: &str, char_pos: usize) -> usize {
    text.char_indices()
        .nth(char_pos)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

fn char_to_line(text: &str, char_pos: usize) -> usize {
    text.chars().take(char_pos).filter(|&c| c == '\n').count()
}

fn line_start_char(text: &str, target_line: usize) -> usize {
    let mut line = 0usize;
    for (idx, ch) in text.chars().enumerate() {
        if line == target_line {
            return idx;
        }
        if ch == '\n' {
            line += 1;
        }
    }
    text.chars().count()
}

fn line_start_byte(text: &str, target_line: usize) -> usize {
    let mut line = 0usize;
    for (b, ch) in text.char_indices() {
        if line == target_line {
            return b;
        }
        if ch == '\n' {
            line += 1;
        }
    }
    text.len()
}

fn line_end_char(text: &str, char_pos: usize) -> usize {
    let chars: Vec<char> = text.chars().collect();
    let mut i = char_pos.min(chars.len());
    while i < chars.len() && chars[i] != '\n' {
        i += 1;
    }
    i
}

fn line_end_byte_with_nl(text: &str, line: usize) -> usize {
    let start = line_start_byte(text, line);
    match text[start..].find('\n') {
        Some(rel) => start + rel + 1,
        None => text.len(),
    }
}

fn line_span_bytes(text: &str, start_line: usize, count: usize) -> (usize, usize) {
    let s = line_start_byte(text, start_line);
    let end_line = start_line.saturating_add(count.saturating_sub(1));
    let e = line_end_byte_with_nl(text, end_line);
    (s, e)
}

fn first_non_ws_char(text: &str, char_pos: usize) -> usize {
    let line = char_to_line(text, char_pos);
    let start = line_start_char(text, line);
    let chars: Vec<char> = text.chars().collect();
    let mut i = start;
    while i < chars.len() && chars[i] != '\n' && (chars[i] == ' ' || chars[i] == '\t') {
        i += 1;
    }
    i
}

/// Counts lines the way Vim does: a final `\n` ends the last line instead of starting a new one.
fn vim_line_count(text: &str) -> usize {
    let n = text.split('\n').count();
    let n = if text.ends_with('\n') { n - 1 } else { n };
    n.max(1)
}

fn move_vertical_char(text: &str, cur: usize, delta: isize) -> usize {
    let line = char_to_line(text, cur);
    let line_start = line_start_char(text, line);
    let col = cur.saturating_sub(line_start);
    let total_lines = vim_line_count(text);
    let target_line = if delta >= 0 {
        line.saturating_add(delta as usize)
            .min(total_lines.saturating_sub(1))
    } else {
        line.saturating_sub(delta.unsigned_abs())
    };
    let t_start = line_start_char(text, target_line);
    let t_end = line_end_char(text, t_start);
    t_start.saturating_add(col).min(t_end)
}

fn is_word_char_vim(ch: char, big: bool) -> bool {
    if big {
        !ch.is_whitespace()
    } else {
        ch.is_alphanumeric() || ch == '_'
    }
}

fn move_word_forward(chars: &[char], cur: usize, count: usize, big: bool) -> usize {
    let mut i = cur.min(chars.len());
    for _ in 0..count {
        if i >= chars.len() {
            break;
        }
        let start_kind = is_word_char_vim(chars[i], big);
        if !chars[i].is_whitespace() {
            while i < chars.len()
                && !chars[i].is_whitespace()
                && is_word_char_vim(chars[i], big) == start_kind
            {
                i += 1;
            }
        }
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
    }
    i
}

fn move_word_back(chars: &[char], cur: usize, count: usize, big: bool) -> usize {
    let mut i = cur.min(chars.len());
    for _ in 0..count {
        if i == 0 {
            break;
        }
        i -= 1;
        while i > 0 && chars[i].is_whitespace() {
            i -= 1;
        }
        let kind = is_word_char_vim(chars[i], big);
        while i > 0 && !chars[i - 1].is_whitespace() && is_word_char_vim(chars[i - 1], big) == kind
        {
            i -= 1;
        }
    }
    i
}

fn move_word_end(chars: &[char], cur: usize, count: usize, big: bool) -> usize {
    let mut i = cur.min(chars.len().saturating_sub(1));
    for _ in 0..count {
        if i + 1 >= chars.len() {
            break;
        }
        i += 1;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let kind = is_word_char_vim(chars[i], big);
        while i + 1 < chars.len()
            && !chars[i + 1].is_whitespace()
            && is_word_char_vim(chars[i + 1], big) == kind
        {
            i += 1;
        }
    }
    i.min(chars.len().saturating_sub(1))
}

fn move_paragraph(text: &str, cur: usize, forward: bool, count: usize) -> usize {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut line = char_to_line(text, cur);
    for _ in 0..count {
        if forward {
            while line + 1 < lines.len() && !lines[line].trim().is_empty() {
                line += 1;
            }
            while line + 1 < lines.len() && lines[line].trim().is_empty() {
                line += 1;
            }
        } else {
            line = line.saturating_sub(1);
            while line > 0 && lines[line].trim().is_empty() {
                line -= 1;
            }
            while line > 0 && !lines[line - 1].trim().is_empty() {
                line -= 1;
            }
        }
    }
    line_start_char(text, line)
}

fn word_under_cursor(chars: &[char], cur: usize) -> String {
    if cur >= chars.len() || !is_word_char_vim(chars[cur], false) {
        return String::new();
    }
    let mut s = cur;
    while s > 0 && is_word_char_vim(chars[s - 1], false) {
        s -= 1;
    }
    let mut e = cur + 1;
    while e < chars.len() && is_word_char_vim(chars[e], false) {
        e += 1;
    }
    chars[s..e].iter().collect()
}

fn search_buffer_char(text: &str, cur: usize, pat: &str, forward: bool) -> Option<usize> {
    if pat.is_empty() {
        return None;
    }
    let cur_byte = char_to_byte(text, cur);
    if forward {
        let start = text[cur_byte..]
            .chars()
            .next()
            .map(|c| cur_byte + c.len_utf8())
            .unwrap_or(text.len());
        let found = text[start..]
            .find(pat)
            .map(|r| start + r)
            .or_else(|| text.find(pat))?;
        Some(text[..found].chars().count())
    } else {
        let found = text[..cur_byte].rfind(pat).or_else(|| text.rfind(pat))?;
        Some(text[..found].chars().count())
    }
}

fn invert_char_motion(kind: PendingCharMotion) -> PendingCharMotion {
    match kind {
        PendingCharMotion::FindFwd => PendingCharMotion::FindBack,
        PendingCharMotion::FindBack => PendingCharMotion::FindFwd,
        PendingCharMotion::TillFwd => PendingCharMotion::TillBack,
        PendingCharMotion::TillBack => PendingCharMotion::TillFwd,
    }
}

fn find_char_motion(
    text: &str,
    cur: usize,
    kind: PendingCharMotion,
    target: char,
    count: usize,
) -> Option<usize> {
    let chars: Vec<char> = text.chars().collect();
    let line = char_to_line(text, cur);
    let l_start = line_start_char(text, line);
    let l_end = line_end_char(text, cur);
    let mut remaining = count.max(1);
    match kind {
        PendingCharMotion::FindFwd | PendingCharMotion::TillFwd => {
            for (i, &c) in chars.iter().enumerate().take(l_end).skip(cur + 1) {
                if c == target {
                    remaining -= 1;
                    if remaining == 0 {
                        return Some(if matches!(kind, PendingCharMotion::TillFwd) {
                            i.saturating_sub(1)
                        } else {
                            i
                        });
                    }
                }
            }
            None
        }
        PendingCharMotion::FindBack | PendingCharMotion::TillBack => {
            for i in (l_start..cur).rev() {
                if chars[i] == target {
                    remaining -= 1;
                    if remaining == 0 {
                        return Some(if matches!(kind, PendingCharMotion::TillBack) {
                            i + 1
                        } else {
                            i
                        });
                    }
                }
            }
            None
        }
    }
}

fn find_text_object(text: &str, cur: usize, obj: char, around: bool) -> Option<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    if obj == 'w' {
        if cur >= chars.len() {
            return None;
        }
        let kind = is_word_char_vim(chars[cur], false);
        let mut s = cur;
        while s > 0 && is_word_char_vim(chars[s - 1], false) == kind {
            s -= 1;
        }
        let mut e = cur + 1;
        while e < chars.len() && is_word_char_vim(chars[e], false) == kind {
            e += 1;
        }
        if around {
            while e < chars.len() && chars[e] == ' ' {
                e += 1;
            }
        }
        return Some((char_to_byte(text, s), char_to_byte(text, e)));
    }
    if matches!(obj, '"' | '\'' | '`') {
        let line = char_to_line(text, cur);
        let l_start = line_start_char(text, line);
        let l_end = line_end_char(text, cur);
        let left = (l_start..=cur)
            .rev()
            .find(|&i| i < chars.len() && chars[i] == obj)?;
        let right = ((cur.max(left + 1))..l_end).find(|&i| chars[i] == obj)?;
        let (s, e) = if around {
            (left, right + 1)
        } else {
            (left + 1, right)
        };
        return Some((char_to_byte(text, s), char_to_byte(text, e)));
    }
    let (open, close) = match obj {
        '(' | ')' | 'b' => ('(', ')'),
        '[' | ']' => ('[', ']'),
        '{' | '}' | 'B' => ('{', '}'),
        '<' | '>' => ('<', '>'),
        _ => return None,
    };
    let mut depth = 0usize;
    let mut left = None;
    for i in (0..=cur.min(chars.len().saturating_sub(1))).rev() {
        if chars[i] == close && i != cur {
            depth += 1;
        } else if chars[i] == open {
            if depth == 0 {
                left = Some(i);
                break;
            }
            depth -= 1;
        }
    }
    let open_idx = left?;
    let mut depth = 0usize;
    let mut right = None;
    for (i, &c) in chars.iter().enumerate().skip(open_idx + 1) {
        if c == open {
            depth += 1;
        } else if c == close {
            if depth == 0 {
                right = Some(i);
                break;
            }
            depth -= 1;
        }
    }
    let close_idx = right?;
    let (s, e) = if around {
        (open_idx, close_idx + 1)
    } else {
        (open_idx + 1, close_idx)
    };
    Some((char_to_byte(text, s), char_to_byte(text, e)))
}

fn visual_byte_bounds(text: &str, anchor: usize, head: usize, linewise: bool) -> (usize, usize) {
    let (a, b) = if anchor <= head {
        (anchor, head)
    } else {
        (head, anchor)
    };
    if linewise {
        let sl = char_to_line(text, a);
        let el = char_to_line(text, b);
        line_span_bytes(text, sl, el.saturating_sub(sl) + 1)
    } else {
        let total = text.chars().count();
        (
            char_to_byte(text, a),
            char_to_byte(text, (b + 1).min(total)),
        )
    }
}

fn indent_lines(slice: &str, indent: &str) -> String {
    let mut out = String::with_capacity(slice.len() + indent.len() * 2);
    for (i, seg) in slice.split_inclusive('\n').enumerate() {
        if i > 0 || !seg.is_empty() {
            if seg != "\n" {
                out.push_str(indent);
            }
            out.push_str(seg);
        }
    }
    out
}

fn dedent_lines(slice: &str, width: usize) -> String {
    let mut out = String::with_capacity(slice.len());
    for seg in slice.split_inclusive('\n') {
        if let Some(rest) = seg.strip_prefix('\t') {
            out.push_str(rest);
        } else {
            let spaces = seg.bytes().take(width).take_while(|&b| b == b' ').count();
            out.push_str(&seg[spaces..]);
        }
    }
    out
}

fn utf8_prefix_len(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let end = utf8_prefix_len(s, max_bytes);
        s.truncate(end);
    }
}

/// Splits each edit into one edit for each changed line, for the bookmark log only.
///
/// `buf` holds the text before the edits. The split applies only when the old text and the
/// replacement hold the same number of line breaks. Other edits stay whole.
fn split_edits_by_line(buf: &RopeBuffer, edits: &[TextEdit]) -> Vec<TextEdit> {
    let mut out = Vec::with_capacity(edits.len());
    for edit in edits {
        let breaks = edit.replacement.matches('\n').count();
        let old = if breaks == 0 {
            None
        } else {
            buf.slice_utf8(edit.range.clone()).ok()
        };
        let Some(old) = old.filter(|o| o.matches('\n').count() == breaks) else {
            out.push(edit.clone());
            continue;
        };
        let mut start = edit.range.start.0;
        for (old_line, new_line) in old.split('\n').zip(edit.replacement.split('\n')) {
            let end = start.saturating_add(old_line.len() as u64);
            if old_line != new_line {
                out.push(TextEdit {
                    range: ByteOffset(start)..ByteOffset(end),
                    replacement: new_line.to_owned(),
                });
            }
            start = end.saturating_add(1);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(key: &str) -> ModalKey {
        ModalKey {
            key: key.to_owned(),
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    #[test]
    fn modal_bounds_nested_macro_replay_steps() {
        let mut engine = DefaultModalEngine::new();
        engine.set_mode(KeymapMode::Vim);
        let mut buf = RopeBuffer::from_str("");
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let mut history = UndoTree::new();

        // @a: 999@b ; @b: ix<Esc>999@a
        let mut macro_a = vec![mk("9"), mk("9"), mk("9"), mk("@"), mk("b")];
        let macro_b = vec![
            mk("i"),
            mk("x"),
            mk("Escape"),
            mk("9"),
            mk("9"),
            mk("9"),
            mk("@"),
            mk("a"),
        ];
        engine.macros.insert('a', std::mem::take(&mut macro_a));
        engine.macros.insert('b', macro_b);

        engine.handle_key(&mk("@"), &mut buf, &mut cursors, &mut history);
        engine.handle_key(&mk("a"), &mut buf, &mut cursors, &mut history);
        assert!(buf.len_bytes().0 <= MAX_MACRO_REPLAY_STEPS as u64);
        assert_eq!(engine.macro_depth, 0);
        assert_eq!(engine.macro_steps_remaining, 0);
    }

    #[test]
    fn modal_caps_command_search_register_and_ex_subst() {
        let mut engine = DefaultModalEngine::new();
        engine.set_mode(KeymapMode::Vim);
        let mut buf = RopeBuffer::from_str("a".repeat(5_000).as_str());
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let mut history = UndoTree::new();

        engine.handle_key(&mk(":"), &mut buf, &mut cursors, &mut history);
        for _ in 0..(MAX_MODAL_CMD_BYTES + 20) {
            engine.handle_key(&mk("a"), &mut buf, &mut cursors, &mut history);
        }
        assert_eq!(engine.command_buffer().len(), MAX_MODAL_CMD_BYTES);
        engine.handle_key(&mk("Escape"), &mut buf, &mut cursors, &mut history);

        engine.handle_key(&mk("/"), &mut buf, &mut cursors, &mut history);
        for _ in 0..(MAX_MODAL_CMD_BYTES + 20) {
            engine.handle_key(&mk("b"), &mut buf, &mut cursors, &mut history);
        }
        assert_eq!(engine.command_buffer().len(), MAX_MODAL_CMD_BYTES);
        engine.handle_key(&mk("Escape"), &mut buf, &mut cursors, &mut history);

        // Register cap including uppercase append on multi-byte UTF-8 text.
        engine.selected_register = Some('a');
        engine.store_register("é".repeat(MAX_REGISTER_BYTES / 2), false);
        engine.selected_register = Some('A');
        engine.store_register("é".repeat(128), false);
        let reg_a = match engine.registers.get(&'a') {
            Some(r) => r,
            None => panic!("register a missing"),
        };
        assert!(reg_a.text.len() <= MAX_REGISTER_BYTES);

        // :%s/a/<2000-byte replacement>/g estimates ~10 MB > MAX_EX_SUBST_BYTES.
        let rep = "x".repeat(2_000);
        let cmd = format!("%s/a/{rep}/g");
        let outcome = engine.exec_ex_command(&cmd, &mut buf, &mut cursors, &mut history);
        assert!(outcome.handled);
        assert!(!outcome.dirty);
        assert_eq!(buf.len_bytes().0, 5_000);
    }
}
