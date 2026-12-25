//! Native Antigravity IDE modalities for headless `srx-editor`:
//! - **Modality A — Sharbh Tab**: inline autocomplete, multi-line Supercomplete diffs,
//!   Tab-to-Jump, and idempotent Tab-to-Import.
//! - **Modality B — Inline Command (`Cmd+I` / `Ctrl+I`)**: targeted selection/cursor edits
//!   with stale `BufferRev` protection, diff preview, and `FileTurnCheckpoint` undo.
//! - **Modality C — Editor UI Integrations**: inline code lenses, in-editor visual diff
//!   overlays with per-hunk accept/reject, and diagnostic auto-fix prompt planning.
//!
//! Zero GPU, network, `wasmtime`, or `unsafe` dependencies.

use crate::buffer::{BufferError, FileTurnCheckpoint, RopeBuffer, TextBuffer, TextEdit};
use crate::diff::{DiffHunk, DiffOp, compute_line_diff};
use crate::modal::{
    GhostPredictionState, PartialAcceptKind, TabArbitrationPolicy, TabDecision,
    accept_prediction_partial, arbitrate_tab,
};
use serde::{Deserialize, Serialize};
use srx_proto::{BufferRev, ByteOffset, ByteSpan};
use thiserror::Error;

/// Maximum inline code lenses extracted per buffer.
pub const MAX_CODE_LENSES: usize = 256;
/// Maximum context lines included in a diagnostic auto-fix prompt.
pub const MAX_DIAGNOSTIC_CONTEXT_LINES: usize = 24;

/// Errors emitted by IDE modality state machines.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdeError {
    #[error("buffer revision mismatch: expected {expected:?}, got {actual:?}")]
    StaleRevision {
        expected: BufferRev,
        actual: BufferRev,
    },
    #[error("no active suggestion to accept")]
    NoActiveSuggestion,
    #[error("invalid inline command state: {0}")]
    InvalidState(String),
    #[error("buffer edit failed: {0}")]
    Buffer(String),
    #[error("hunk index {index} out of range (len={len})")]
    HunkOutOfRange { index: usize, len: usize },
}

impl From<BufferError> for IdeError {
    fn from(err: BufferError) -> Self {
        Self::Buffer(err.to_string())
    }
}

/// Kind of next-intent Tab suggestion active inside the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabSuggestionKind {
    InlineInsert,
    SupercompleteDiff,
    JumpToLocation,
    AutoImport,
}

/// Multi-line diff edit proposed by Supercomplete (`Tab` applies insertions and deletions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupercompleteEdit {
    pub replace_span: ByteSpan,
    pub replacement_text: String,
    pub deleted_preview: String,
    pub inserted_preview: String,
}

/// Predicted next navigation target for Tab-to-Jump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTarget {
    pub line: usize,
    pub col: usize,
    pub reason: String,
}

/// Idempotent top-of-file import suggestion for Tab-to-Import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoImportEdit {
    pub symbol: String,
    pub import_line: String,
    pub insert_line: usize,
}

/// Unified Tab completion state wrapping [`GhostPredictionState`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdeCompletionState {
    pub kind: Option<TabSuggestionKind>,
    pub ghost: Option<GhostPredictionState>,
    pub cursor_byte: Option<ByteOffset>,
    pub supercomplete: Option<SupercompleteEdit>,
    pub jump: Option<JumpTarget>,
    pub auto_import: Option<AutoImportEdit>,
}

/// Outcome returned after accepting a Tab suggestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabAcceptOutcome {
    Edited { new_rev: BufferRev, applied: String },
    Jumped(JumpTarget),
    AlreadyImported { symbol: String },
}

impl IdeCompletionState {
    /// Creates an empty completion state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when any Tab suggestion is active.
    pub fn is_active(&self) -> bool {
        self.kind.is_some()
    }

    /// Proposes an inline insertion at `cursor_byte`.
    pub fn propose_inline(
        &mut self,
        cursor_byte: ByteOffset,
        target_line: u64,
        suggestion: impl Into<String>,
        rev: BufferRev,
    ) {
        self.dismiss();
        let text = suggestion.into();
        if text.is_empty() {
            return;
        }
        self.kind = Some(TabSuggestionKind::InlineInsert);
        self.cursor_byte = Some(cursor_byte);
        self.ghost = Some(GhostPredictionState {
            target_line,
            suggestion: text,
            buffer_rev: rev,
        });
    }

    /// Proposes a multi-line Supercomplete replacement diff.
    pub fn propose_supercomplete(&mut self, edit: SupercompleteEdit) {
        self.dismiss();
        self.kind = Some(TabSuggestionKind::SupercompleteDiff);
        self.supercomplete = Some(edit);
    }

    /// Proposes a Tab-to-Jump cursor relocation.
    pub fn propose_jump(&mut self, target: JumpTarget) {
        self.dismiss();
        self.kind = Some(TabSuggestionKind::JumpToLocation);
        self.jump = Some(target);
    }

    /// Proposes an idempotent top-of-file auto-import.
    pub fn propose_auto_import(&mut self, edit: AutoImportEdit) {
        self.dismiss();
        self.kind = Some(TabSuggestionKind::AutoImport);
        self.auto_import = Some(edit);
    }

    /// Dismisses the active suggestion (`Esc`).
    pub fn dismiss(&mut self) {
        self.kind = None;
        self.ghost = None;
        self.cursor_byte = None;
        self.supercomplete = None;
        self.jump = None;
        self.auto_import = None;
    }

    /// Arbitrates the `Tab` key without dual-apply collisions.
    pub fn resolve_tab_key(
        &self,
        policy: TabArbitrationPolicy,
        lsp_menu_open: bool,
        dedicated_key: bool,
    ) -> TabDecision {
        arbitrate_tab(policy, lsp_menu_open, self.is_active(), dedicated_key)
    }

    /// Accepts one word of an inline ghost suggestion (`Cmd+Right` / `Ctrl+Right`).
    pub fn accept_word(&mut self, buf: &mut RopeBuffer) -> Result<String, IdeError> {
        let Some(ref ghost) = self.ghost else {
            return Err(IdeError::NoActiveSuggestion);
        };
        let Some(cursor) = self.cursor_byte else {
            return Err(IdeError::NoActiveSuggestion);
        };
        let rev = buf.rev();
        let Some((word, remaining)) =
            accept_prediction_partial(ghost, rev, PartialAcceptKind::Word)
        else {
            return Err(IdeError::StaleRevision {
                expected: ghost.buffer_rev,
                actual: rev,
            });
        };
        let edit = TextEdit {
            range: cursor..cursor,
            replacement: word.clone(),
        };
        let new_rev = buf.apply_batch(rev, &[edit])?;
        let next_cursor = ByteOffset(cursor.0.saturating_add(word.len() as u64));
        if let Some(mut rem) = remaining {
            rem.buffer_rev = new_rev;
            self.ghost = Some(rem);
            self.cursor_byte = Some(next_cursor);
        } else {
            self.dismiss();
        }
        Ok(word)
    }

    /// Accepts the full active Tab suggestion (insert, Supercomplete, jump, or auto-import).
    pub fn accept_full(&mut self, buf: &mut RopeBuffer) -> Result<TabAcceptOutcome, IdeError> {
        let kind = self.kind.ok_or(IdeError::NoActiveSuggestion)?;
        match kind {
            TabSuggestionKind::InlineInsert => {
                let ghost = self.ghost.take().ok_or(IdeError::NoActiveSuggestion)?;
                let cursor = self
                    .cursor_byte
                    .take()
                    .ok_or(IdeError::NoActiveSuggestion)?;
                let rev = buf.rev();
                if ghost.buffer_rev != rev {
                    self.dismiss();
                    return Err(IdeError::StaleRevision {
                        expected: ghost.buffer_rev,
                        actual: rev,
                    });
                }
                let applied = ghost.suggestion.clone();
                let new_rev = buf.apply_batch(
                    rev,
                    &[TextEdit {
                        range: cursor..cursor,
                        replacement: applied.clone(),
                    }],
                )?;
                self.dismiss();
                Ok(TabAcceptOutcome::Edited { new_rev, applied })
            }
            TabSuggestionKind::SupercompleteDiff => {
                let sc = self
                    .supercomplete
                    .take()
                    .ok_or(IdeError::NoActiveSuggestion)?;
                let rev = buf.rev();
                if sc.replace_span.rev != rev {
                    self.dismiss();
                    return Err(IdeError::StaleRevision {
                        expected: sc.replace_span.rev,
                        actual: rev,
                    });
                }
                let applied = sc.replacement_text.clone();
                let new_rev = buf.apply_batch(
                    rev,
                    &[TextEdit {
                        range: sc.replace_span.start..sc.replace_span.end,
                        replacement: applied.clone(),
                    }],
                )?;
                self.dismiss();
                Ok(TabAcceptOutcome::Edited { new_rev, applied })
            }
            TabSuggestionKind::JumpToLocation => {
                let target = self.jump.take().ok_or(IdeError::NoActiveSuggestion)?;
                self.dismiss();
                Ok(TabAcceptOutcome::Jumped(target))
            }
            TabSuggestionKind::AutoImport => {
                let imp = self
                    .auto_import
                    .take()
                    .ok_or(IdeError::NoActiveSuggestion)?;
                self.dismiss();
                let full_text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
                let needle = imp.import_line.trim();
                if full_text.lines().any(|line| line.trim() == needle) {
                    return Ok(TabAcceptOutcome::AlreadyImported { symbol: imp.symbol });
                }
                let insert_at = buf
                    .line_byte_range(imp.insert_line as u64)
                    .map_or(ByteOffset(0), |r| r.start);
                let mut line = imp.import_line;
                if !line.ends_with('\n') {
                    line.push('\n');
                }
                let rev = buf.rev();
                let new_rev = buf.apply_batch(
                    rev,
                    &[TextEdit {
                        range: insert_at..insert_at,
                        replacement: line.clone(),
                    }],
                )?;
                Ok(TabAcceptOutcome::Edited {
                    new_rev,
                    applied: line,
                })
            }
        }
    }
}

/// Target region for a `Cmd+I` / `Ctrl+I` inline command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineCommandTarget {
    Selection(ByteSpan),
    Cursor(ByteOffset),
}

/// Lifecycle state for an [`InlineCommandSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineCommandStatus {
    Prompting,
    Previewing,
    Applied,
    Rejected,
}

/// Active `Cmd+I` / `Ctrl+I` inline command session with diff preview and checkpoint undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineCommandSession {
    pub target: InlineCommandTarget,
    pub buffer_rev: BufferRev,
    pub prompt: String,
    pub proposed_text: Option<String>,
    pub staged_diff: Vec<DiffHunk>,
    pub status: InlineCommandStatus,
    pub undo_checkpoint: Option<FileTurnCheckpoint>,
}

impl InlineCommandSession {
    /// Opens an inline command targeting a selected span.
    pub fn open_for_selection(span: ByteSpan, prompt: impl Into<String>) -> Self {
        Self {
            target: InlineCommandTarget::Selection(span),
            buffer_rev: span.rev,
            prompt: prompt.into(),
            proposed_text: None,
            staged_diff: Vec::new(),
            status: InlineCommandStatus::Prompting,
            undo_checkpoint: None,
        }
    }

    /// Opens an inline command generating net-new code at `cursor`.
    pub fn open_at_cursor(
        cursor: ByteOffset,
        buffer_rev: BufferRev,
        prompt: impl Into<String>,
    ) -> Self {
        Self {
            target: InlineCommandTarget::Cursor(cursor),
            buffer_rev,
            prompt: prompt.into(),
            proposed_text: None,
            staged_diff: Vec::new(),
            status: InlineCommandStatus::Prompting,
            undo_checkpoint: None,
        }
    }

    /// Stages a proposed replacement and computes its line diff. Fails closed on stale `BufferRev`.
    pub fn stage_proposal(
        &mut self,
        buf: &RopeBuffer,
        replacement: String,
    ) -> Result<&[DiffHunk], IdeError> {
        let current_rev = buf.rev();
        if current_rev != self.buffer_rev {
            return Err(IdeError::StaleRevision {
                expected: self.buffer_rev,
                actual: current_rev,
            });
        }
        let original = match self.target {
            InlineCommandTarget::Selection(span) => buf.slice_utf8(span.start..span.end)?,
            InlineCommandTarget::Cursor(_) => String::new(),
        };
        let report = compute_line_diff(&original, &replacement);
        self.proposed_text = Some(replacement);
        self.staged_diff = report.hunks;
        self.status = InlineCommandStatus::Previewing;
        Ok(&self.staged_diff)
    }

    /// Records a [`FileTurnCheckpoint`] pre-image and applies the staged edit.
    pub fn accept(&mut self, buf: &mut RopeBuffer) -> Result<BufferRev, IdeError> {
        if self.status != InlineCommandStatus::Previewing {
            return Err(IdeError::InvalidState(
                "accept requires Previewing status".to_owned(),
            ));
        }
        let current_rev = buf.rev();
        if current_rev != self.buffer_rev {
            return Err(IdeError::StaleRevision {
                expected: self.buffer_rev,
                actual: current_rev,
            });
        }
        let replacement = self
            .proposed_text
            .clone()
            .ok_or(IdeError::NoActiveSuggestion)?;
        let checkpoint = buf.checkpoint()?;
        let range = match self.target {
            InlineCommandTarget::Selection(span) => span.start..span.end,
            InlineCommandTarget::Cursor(off) => off..off,
        };
        let new_rev = buf.apply_batch(current_rev, &[TextEdit { range, replacement }])?;
        self.undo_checkpoint = Some(checkpoint);
        self.buffer_rev = new_rev;
        self.status = InlineCommandStatus::Applied;
        Ok(new_rev)
    }

    /// Rejects the staged inline edit without mutating the buffer.
    pub fn reject(&mut self) {
        self.proposed_text = None;
        self.staged_diff.clear();
        self.status = InlineCommandStatus::Rejected;
    }
}

/// Action offered by an inline code lens above a code symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodeLensAction {
    Refactor,
    WriteTests,
    Explain,
    Fix,
}

impl CodeLensAction {
    /// Returns the short UI label rendered above the symbol.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Refactor => "Refactor",
            Self::WriteTests => "Write Tests",
            Self::Explain => "Explain",
            Self::Fix => "Fix",
        }
    }
}

/// One inline code lens attached to a `0`-based line and symbol name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeLensItem {
    pub line: usize,
    pub symbol_name: String,
    pub action: CodeLensAction,
    pub label: String,
}

fn extract_ident_after(line: &str, prefix: &str) -> Option<String> {
    let rest = line.strip_prefix(prefix)?;
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() { None } else { Some(ident) }
}

/// Extracts bounded inline code lenses for `.rs`, `.ts`, `.js`, `.py`, `.go`, and `.sn` files.
pub fn extract_code_lenses(text: &str, language_ext: &str) -> Vec<CodeLensItem> {
    let ext = language_ext.trim_start_matches('.').to_ascii_lowercase();
    let mut out = Vec::new();
    for (line_idx, raw_line) in text.lines().enumerate() {
        if out.len() >= MAX_CODE_LENSES {
            break;
        }
        let trimmed = raw_line.trim_start();
        let sym = match ext.as_str() {
            "rs" | "sn" => extract_ident_after(trimmed, "pub async fn ")
                .or_else(|| extract_ident_after(trimmed, "pub fn "))
                .or_else(|| extract_ident_after(trimmed, "async fn "))
                .or_else(|| extract_ident_after(trimmed, "fn "))
                .or_else(|| extract_ident_after(trimmed, "pub struct "))
                .or_else(|| extract_ident_after(trimmed, "struct "))
                .or_else(|| extract_ident_after(trimmed, "pub enum "))
                .or_else(|| extract_ident_after(trimmed, "enum ")),
            "ts" | "tsx" | "js" | "jsx" => extract_ident_after(trimmed, "export async function ")
                .or_else(|| extract_ident_after(trimmed, "export function "))
                .or_else(|| extract_ident_after(trimmed, "async function "))
                .or_else(|| extract_ident_after(trimmed, "function "))
                .or_else(|| extract_ident_after(trimmed, "export class "))
                .or_else(|| extract_ident_after(trimmed, "class ")),
            "py" => extract_ident_after(trimmed, "async def ")
                .or_else(|| extract_ident_after(trimmed, "def "))
                .or_else(|| extract_ident_after(trimmed, "class ")),
            "go" => extract_ident_after(trimmed, "func "),
            _ => None,
        };
        if let Some(symbol_name) = sym {
            for action in [
                CodeLensAction::Refactor,
                CodeLensAction::WriteTests,
                CodeLensAction::Explain,
            ] {
                if out.len() >= MAX_CODE_LENSES {
                    break;
                }
                out.push(CodeLensItem {
                    line: line_idx,
                    symbol_name: symbol_name.clone(),
                    action,
                    label: action.label().to_owned(),
                });
            }
        }
    }
    out
}

/// Review state of one hunk inside an in-editor visual diff overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InlineDiffHunkState {
    Pending,
    Accepted,
    Rejected,
}

/// Entry combining a [`DiffHunk`] with its accept/reject decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayDiffHunk {
    pub hunk: DiffHunk,
    pub state: InlineDiffHunkState,
}

/// In-editor red/green visual diff overlay supporting per-hunk accept/reject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineDiffOverlay {
    pub base_text: String,
    pub proposed_text: String,
    pub hunks: Vec<OverlayDiffHunk>,
}

impl InlineDiffOverlay {
    /// Computes an overlay diff between `base_text` and `proposed_text`.
    pub fn from_texts(base_text: impl Into<String>, proposed_text: impl Into<String>) -> Self {
        let base = base_text.into();
        let prop = proposed_text.into();
        let report = compute_line_diff(&base, &prop);
        let hunks = report
            .hunks
            .into_iter()
            .map(|hunk| OverlayDiffHunk {
                hunk,
                state: InlineDiffHunkState::Pending,
            })
            .collect();
        Self {
            base_text: base,
            proposed_text: prop,
            hunks,
        }
    }

    /// Accepts one hunk by index.
    pub fn accept_hunk(&mut self, index: usize) -> Result<(), IdeError> {
        let len = self.hunks.len();
        let entry = self
            .hunks
            .get_mut(index)
            .ok_or(IdeError::HunkOutOfRange { index, len })?;
        entry.state = InlineDiffHunkState::Accepted;
        Ok(())
    }

    /// Rejects one hunk by index.
    pub fn reject_hunk(&mut self, index: usize) -> Result<(), IdeError> {
        let len = self.hunks.len();
        let entry = self
            .hunks
            .get_mut(index)
            .ok_or(IdeError::HunkOutOfRange { index, len })?;
        entry.state = InlineDiffHunkState::Rejected;
        Ok(())
    }

    /// Marks every hunk accepted.
    pub fn accept_all(&mut self) {
        for h in &mut self.hunks {
            h.state = InlineDiffHunkState::Accepted;
        }
    }

    /// Marks every hunk rejected.
    pub fn reject_all(&mut self) {
        for h in &mut self.hunks {
            h.state = InlineDiffHunkState::Rejected;
        }
    }

    /// Materializes final text keeping only accepted hunks (pending/rejected stay as base lines).
    pub fn materialize_text(&self) -> String {
        if self.hunks.is_empty() {
            return self.base_text.clone();
        }
        let base_lines: Vec<&str> = self.base_text.lines().collect();
        let mut out: Vec<String> = Vec::new();
        let mut cursor = 0usize; // 0-based index into base_lines
        for entry in &self.hunks {
            let start = entry.hunk.old_start.saturating_sub(1) as usize;
            let count = entry.hunk.old_count as usize;
            while cursor < start && cursor < base_lines.len() {
                out.push(base_lines[cursor].to_owned());
                cursor += 1;
            }
            if entry.state == InlineDiffHunkState::Accepted {
                for dl in &entry.hunk.lines {
                    if matches!(dl.op, DiffOp::Equal | DiffOp::Insert) {
                        out.push(dl.text.clone());
                    }
                }
            } else {
                for dl in &entry.hunk.lines {
                    if matches!(dl.op, DiffOp::Equal | DiffOp::Delete) {
                        out.push(dl.text.clone());
                    }
                }
            }
            cursor = start.saturating_add(count).min(base_lines.len());
        }
        while cursor < base_lines.len() {
            out.push(base_lines[cursor].to_owned());
            cursor += 1;
        }
        let mut joined = out.join("\n");
        if self.base_text.ends_with('\n') && !joined.is_empty() {
            joined.push('\n');
        }
        joined
    }
}

/// Severity of an inline editor diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

/// Compiler or linter diagnostic anchored to a file location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorDiagnostic {
    pub file_path: String,
    pub line: usize,
    pub col: usize,
    pub code: String,
    pub message: String,
    pub severity: DiagnosticSeverity,
}

/// Bounded auto-fix prompt anchored to a diagnostic and surrounding lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticAutoFixPlan {
    pub file_path: String,
    pub line: usize,
    pub prompt: String,
}

/// Maximum UTF-8 bytes retained per surrounding source line in an auto-fix prompt.
pub const MAX_DIAGNOSTIC_LINE_BYTES: usize = 512;

fn is_forbidden_diag_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn sanitize_diagnostic_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    while let Some(next) = chars.next() {
                        if is_osc && next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        let mapped = if ch == '\t' { ' ' } else { ch };
        if is_forbidden_diag_char(mapped) {
            continue;
        }
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

/// Builds a bounded diagnostic auto-fix prompt from `diag` and surrounding source lines.
pub fn build_diagnostic_autofix(
    diag: &EditorDiagnostic,
    surrounding_lines: &[&str],
) -> DiagnosticAutoFixPlan {
    let mut context = String::new();
    for line in surrounding_lines.iter().take(MAX_DIAGNOSTIC_CONTEXT_LINES) {
        context.push_str(&sanitize_diagnostic_text(line, MAX_DIAGNOSTIC_LINE_BYTES));
        context.push('\n');
    }
    let clean_code = sanitize_diagnostic_text(&diag.code, 64);
    let clean_path = sanitize_diagnostic_text(&diag.file_path, 512);
    let clean_msg = sanitize_diagnostic_text(&diag.message, 512);
    let prompt = format!(
        "Fix {:?} [{}] in {}:{}:{} — {}\n\nContext:\n{}",
        diag.severity, clean_code, clean_path, diag.line, diag.col, clean_msg, context
    );
    DiagnosticAutoFixPlan {
        file_path: clean_path,
        line: diag.line,
        prompt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_inline_word_supercomplete_jump_and_idempotent_import() -> Result<(), IdeError> {
        let mut buf = RopeBuffer::from_str("fn main() {}\n");
        let mut state = IdeCompletionState::new();
        state.propose_inline(ByteOffset(10), 0, "println!(\"hi\");", buf.rev());
        assert_eq!(
            state.resolve_tab_key(TabArbitrationPolicy::PredictionFirst, true, false),
            TabDecision::AcceptPrediction
        );
        let word = state.accept_word(&mut buf)?;
        assert_eq!(word, "println!(\"hi\");");
        assert!(!state.is_active());

        // Supercomplete multi-line edit
        let rev = buf.rev();
        state.propose_supercomplete(SupercompleteEdit {
            replace_span: ByteSpan {
                start: ByteOffset(0),
                end: buf.len_bytes(),
                rev,
            },
            replacement_text: "use std::fmt;\nfn main() {}\n".to_owned(),
            deleted_preview: "fn main() {}".to_owned(),
            inserted_preview: "use std::fmt;\nfn main() {}".to_owned(),
        });
        assert!(matches!(
            state.accept_full(&mut buf)?,
            TabAcceptOutcome::Edited { .. }
        ));

        // Idempotent Tab-to-Import must not duplicate existing line
        state.propose_auto_import(AutoImportEdit {
            symbol: "fmt".to_owned(),
            import_line: "use std::fmt;".to_owned(),
            insert_line: 0,
        });
        assert!(matches!(
            state.accept_full(&mut buf)?,
            TabAcceptOutcome::AlreadyImported { .. }
        ));

        // Tab-to-Jump
        state.propose_jump(JumpTarget {
            line: 5,
            col: 4,
            reason: "next edit site".to_owned(),
        });
        assert!(matches!(
            state.accept_full(&mut buf)?,
            TabAcceptOutcome::Jumped(_)
        ));
        Ok(())
    }

    #[test]
    fn inline_command_guards_stale_rev_and_records_checkpoint() -> Result<(), IdeError> {
        let mut buf = RopeBuffer::from_str("let x = 1;\n");
        let rev = buf.rev();
        let mut cmd = InlineCommandSession::open_for_selection(
            ByteSpan {
                start: ByteOffset(0),
                end: buf.len_bytes(),
                rev,
            },
            "Rename x to count",
        );
        let hunks = cmd.stage_proposal(&buf, "let count = 1;\n".to_owned())?;
        assert!(!hunks.is_empty());
        let _new_rev = cmd.accept(&mut buf)?;
        assert_eq!(cmd.status, InlineCommandStatus::Applied);
        assert!(cmd.undo_checkpoint.is_some());
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "let count = 1;\n"
        );
        Ok(())
    }

    #[test]
    fn code_lenses_visual_diff_and_diagnostic_autofix() -> Result<(), IdeError> {
        let src = "pub fn alpha() {}\nstruct Beta;\n";
        let lenses = extract_code_lenses(src, "rs");
        assert!(
            lenses
                .iter()
                .any(|l| l.symbol_name == "alpha" && l.action == CodeLensAction::WriteTests)
        );
        assert!(
            lenses
                .iter()
                .any(|l| l.symbol_name == "Beta" && l.action == CodeLensAction::Explain)
        );

        let mut overlay = InlineDiffOverlay::from_texts("a\nb\nc\n", "a\nB\nc\n");
        assert_eq!(overlay.hunks.len(), 1);
        assert_eq!(overlay.materialize_text(), "a\nb\nc\n");
        overlay.accept_hunk(0)?;
        assert_eq!(overlay.materialize_text(), "a\nB\nc\n");
        overlay.reject_hunk(0)?;
        assert_eq!(overlay.materialize_text(), "a\nb\nc\n");

        let plan = build_diagnostic_autofix(
            &EditorDiagnostic {
                file_path: "src/lib.rs".to_owned(),
                line: 10,
                col: 5,
                code: "E0308".to_owned(),
                message: "mismatched types".to_owned(),
                severity: DiagnosticSeverity::Error,
            },
            &["let x: i32 = \"hi\";"],
        );
        assert!(plan.prompt.contains("E0308"));
        assert!(plan.prompt.contains("src/lib.rs:10:5"));
        Ok(())
    }

    #[test]
    fn diagnostic_autofix_strips_ansi_invisibles_and_caps_surrounding_lines() {
        let oversized = "x".repeat(MAX_DIAGNOSTIC_LINE_BYTES * 3);
        let plan = build_diagnostic_autofix(
            &EditorDiagnostic {
                file_path: "src/\x1b[31mlib\u{202E}.rs".to_owned(),
                line: 4,
                col: 1,
                code: "E0308\x1b]0;spoof\x07".to_owned(),
                message: "bad\u{E0041}\x1b[2Jtype".to_owned(),
                severity: DiagnosticSeverity::Error,
            },
            &["\x1b[32mlet a = 1;\x1b[0m\u{200B}", &oversized],
        );
        assert_eq!(plan.file_path, "src/lib.rs");
        assert!(!plan.prompt.contains('\x1b'));
        assert!(!plan.prompt.contains('\u{202E}'));
        assert!(!plan.prompt.contains('\u{E0041}'));
        assert!(!plan.prompt.contains('\u{200B}'));
        assert!(plan.prompt.contains("[E0308]"));
        assert!(plan.prompt.contains("badtype"));
        assert!(plan.prompt.contains("let a = 1;"));
        let last_line = plan.prompt.lines().last().unwrap_or("");
        assert_eq!(last_line.len(), MAX_DIAGNOSTIC_LINE_BYTES);
    }
}
