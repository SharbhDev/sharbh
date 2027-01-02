//! Pure-Rust RSCode IDE workbench controller (`FF-146`–`FF-149`, `FF-151`, `VER-SURF-55`).
//!
//! Composes `srx-kit` headless workbench models (`EditorGrid`, `QuickInputState`, chrome,
//! layouts, settings/keybindings, `I18nCatalog`), `srx-editor` ergonomics (`EditorSession`,
//! `UndoTree`, Find/Replace, folding, brackets, wrap, sticky scroll, minimap, snippets,
//! suspicious Unicode, `ThreeWayMergeDoc`), LSP overlay state, and SCM parity (`QuickDiffGutter`,
//! `MultiDiffToggle`, `ScmGraphModel`, `FileTimelineModel`).
//!
//! Zero OS WebView dependencies and zero new external crates.

use crate::workspace::EditorDocument;
use serde::{Deserialize, Serialize};
use srx_editor::{
    AutoSavePolicy, BracketPairMatch, BracketSpan, BufferFindMatch, BufferFindOptions, BufferRev,
    ByteOffset, CharOffset, CompoundGotoQuery, CursorSelection, DiffOp, EditorSession,
    FenwickHeightIndex, FindError, FoldRange, FoldState, HeightIndex, LocalHistoryRing,
    MAX_MULTI_CURSOR_LIMIT, MAX_REPLACE_EXPANDED_DESKTOP_BYTES, MAX_STICKY_HEADERS, MAX_UNDO_BYTES,
    MergeResolution, MinimapRow, MultiCursorState, ReadOnlyGuard, RopeBuffer, SnippetContext,
    SnippetSession, StickyHeader, SuspiciousCharSpan, TextBuffer, TextEdit, ThreeWayMergeDoc,
    VisualLineSegment, WrapMode, build_regex_replace_edits, build_replace_edits,
    compute_bracket_colorization, compute_indent_folds, compute_line_diff, compute_minimap_slice,
    compute_sticky_headers, compute_three_way_merge, compute_wrapped_lines, expand_snippet,
    find_in_buffer, find_regex_in_buffer, match_bracket_at, scan_suspicious_chars,
};
use srx_kit::{
    BottomPanelState, BottomPanelTab, BreadcrumbItem, BreadcrumbTrail, CenteredLayoutState,
    ContextMenuState, EditorGrid, EditorGroupId, I18nCatalog, KeybindingEditorModel,
    MenuBarSection, NamedLayout, NamedLayoutRegistry, PartRegion, QuickInputState,
    SecondarySideBarState, SettingsSearchModel, SplitAxis, SurfaceError, ZenModeSnapshot,
    ZenModeState,
};
use std::collections::BTreeMap;

/// Maximum LSP overlay items retained per category to prevent unbounded UI memory growth.
pub const MAX_LSP_OVERLAY_ITEMS: usize = 2_048;
/// Maximum SCM graph commit nodes retained in [`ScmGraphModel`].
pub const MAX_SCM_GRAPH_COMMITS: usize = 1_024;
/// Maximum timeline entries retained in [`FileTimelineModel`].
pub const MAX_TIMELINE_ENTRIES: usize = 256;

/// Single diagnostic rendered inside [`LspOverlayState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspOverlayDiagnostic {
    pub path: String,
    pub line: u32,
    pub character: u32,
    pub severity: u8,
    pub code: Option<String>,
    pub message: String,
}

/// Completion item shown in the IDE completion popup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspOverlayCompletion {
    pub label: String,
    pub insert_text: String,
    pub detail: Option<String>,
}

/// Inline inlay hint rendered next to code spans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspOverlayInlayHint {
    pub line: u32,
    pub character: u32,
    pub label: String,
}

/// Document or workspace symbol entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspOverlaySymbol {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub line: u32,
}

/// Quick-fix or refactor code action entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspOverlayCodeAction {
    pub title: String,
    pub kind: Option<String>,
    pub is_preferred: bool,
    #[serde(default)]
    pub edits: Vec<srx_proto::LspFileEditsDto>,
}

/// Hierarchy node used for both Call Hierarchy and Type Hierarchy overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspHierarchyNode {
    pub name: String,
    pub detail: Option<String>,
    pub path: String,
    pub line: u32,
    pub depth: u16,
}

/// Semantic token highlight span overlaid on top of syntactic highlighting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspSemanticSpan {
    pub line: u32,
    pub start_char: u32,
    pub length: u32,
    pub token_type: String,
}

/// Preview entry for an LSP cross-file rename operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspRenamePreviewEntry {
    pub path: String,
    pub line: u32,
    pub old_text: String,
    pub new_text: String,
}

/// Stateful LSP UI overlay backing `FF-147`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LspOverlayState {
    pub diagnostics: Vec<LspOverlayDiagnostic>,
    pub hover_card: Option<String>,
    pub completions: Vec<LspOverlayCompletion>,
    pub completion_cursor: usize,
    pub signature_help: Option<String>,
    pub inlay_hints: Vec<LspOverlayInlayHint>,
    pub doc_symbols: Vec<LspOverlaySymbol>,
    pub workspace_symbols: Vec<LspOverlaySymbol>,
    pub code_actions: Vec<LspOverlayCodeAction>,
    pub call_hierarchy: Vec<LspHierarchyNode>,
    pub type_hierarchy: Vec<LspHierarchyNode>,
    pub semantic_spans: Vec<LspSemanticSpan>,
    pub rename_preview: Vec<LspRenamePreviewEntry>,
}

impl LspOverlayState {
    /// Replaces diagnostics capped at [`MAX_LSP_OVERLAY_ITEMS`].
    pub fn set_diagnostics(&mut self, mut items: Vec<LspOverlayDiagnostic>) {
        items.truncate(MAX_LSP_OVERLAY_ITEMS);
        self.diagnostics = items;
    }

    /// Projects a canonical [`srx_proto::LspDiagSummary`] into this overlay within [`MAX_LSP_OVERLAY_ITEMS`].
    pub fn ingest_protocol_lsp_diag(&mut self, diag: &srx_proto::LspDiagSummary) {
        if self.diagnostics.len() >= MAX_LSP_OVERLAY_ITEMS {
            self.diagnostics.remove(0);
        }
        self.diagnostics.push(LspOverlayDiagnostic {
            path: diag.uri.clone(),
            line: diag.line,
            character: diag.character,
            severity: diag.severity,
            code: diag.code.clone(),
            message: diag.message.clone(),
        });
    }

    /// Replaces completions capped at [`MAX_LSP_OVERLAY_ITEMS`] and resets cursor.
    pub fn set_completions(&mut self, mut items: Vec<LspOverlayCompletion>) {
        items.truncate(MAX_LSP_OVERLAY_ITEMS);
        self.completions = items;
        self.completion_cursor = 0;
    }

    /// Moves completion popup cursor down with wraparound.
    pub fn next_completion(&mut self) {
        if !self.completions.is_empty() {
            self.completion_cursor = (self.completion_cursor + 1) % self.completions.len();
        }
    }

    /// Accepts and returns the highlighted completion, clamping stale cursors and clearing the popup.
    pub fn accept_completion(&mut self) -> Option<LspOverlayCompletion> {
        if self.completions.is_empty() {
            return None;
        }
        let idx = self.completion_cursor.min(self.completions.len() - 1);
        let chosen = self.completions.get(idx)?.clone();
        self.completions.clear();
        self.completion_cursor = 0;
        Some(chosen)
    }

    /// Replaces inlay hints capped at [`MAX_LSP_OVERLAY_ITEMS`].
    pub fn set_inlay_hints(&mut self, mut items: Vec<LspOverlayInlayHint>) {
        items.truncate(MAX_LSP_OVERLAY_ITEMS);
        self.inlay_hints = items;
    }

    /// Replaces semantic highlight spans capped at [`MAX_LSP_OVERLAY_ITEMS`].
    pub fn set_semantic_spans(&mut self, mut items: Vec<LspSemanticSpan>) {
        items.truncate(MAX_LSP_OVERLAY_ITEMS);
        self.semantic_spans = items;
    }

    /// Clears transient hover, popup, and signature overlays.
    pub fn dismiss_popups(&mut self) {
        self.hover_card = None;
        self.completions.clear();
        self.completion_cursor = 0;
        self.signature_help = None;
    }
}

/// Per-line SCM Quick Diff gutter marker (`FF-151`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuickDiffMark {
    Added,
    Modified,
    Deleted,
}

/// Bounded, sanitized inline diff preview for a single git hunk (`editor: toggle hunk diff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineHunkPreview {
    pub rel_path: String,
    pub anchor_line_1based: u32,
    pub old_start: u32,
    pub new_start: u32,
    pub deleted_lines: Vec<String>,
    pub added_lines: Vec<String>,
}

/// Gutter marker map computed from `HEAD` vs working-tree text via `srx_editor::compute_line_diff`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuickDiffGutter {
    marks: BTreeMap<u32, QuickDiffMark>,
}

impl QuickDiffGutter {
    /// Computes gutter marks comparing `base_text` (`HEAD`) to `current_text`.
    pub fn compute(base_text: &str, current_text: &str) -> Self {
        let report = compute_line_diff(base_text, current_text);
        let mut marks = BTreeMap::new();
        for hunk in report.hunks {
            let mut saw_delete = false;
            let mut insert_lines = Vec::new();
            for line in hunk.lines {
                match line.op {
                    DiffOp::Delete => saw_delete = true,
                    DiffOp::Insert => {
                        if let Some(new_ln) = line.new_line {
                            insert_lines.push(new_ln);
                        }
                    }
                    DiffOp::Equal => {}
                }
            }
            if insert_lines.is_empty() && saw_delete {
                marks.insert(hunk.new_start.max(1), QuickDiffMark::Deleted);
            } else {
                let kind = if saw_delete {
                    QuickDiffMark::Modified
                } else {
                    QuickDiffMark::Added
                };
                for ln in insert_lines {
                    marks.insert(ln, kind);
                }
            }
        }
        Self { marks }
    }

    /// Returns the gutter mark for a `1`-based line number.
    pub fn mark_at(&self, line_1based: u32) -> Option<QuickDiffMark> {
        self.marks.get(&line_1based).copied()
    }

    /// Returns all marks keyed by `1`-based line number.
    pub fn marks(&self) -> &BTreeMap<u32, QuickDiffMark> {
        &self.marks
    }

    /// Returns sorted `1`-based start lines of each contiguous marked hunk.
    pub fn hunk_start_lines(&self) -> Vec<u32> {
        let mut starts = Vec::new();
        let mut prev_line: Option<u32> = None;
        for (&line, &mark) in &self.marks {
            let is_new_hunk = match prev_line {
                None => true,
                Some(prev) => line > prev.saturating_add(1) || mark == QuickDiffMark::Deleted,
            };
            if is_new_hunk {
                starts.push(line);
            }
            prev_line = Some(line);
        }
        starts
    }
}

/// View mode toggle for single-file vs multi-file diff review (`FF-151`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DiffViewLayout {
    #[default]
    SingleFile,
    MultiFile,
}

/// Multi-file diff toggle state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiDiffToggle {
    pub layout: DiffViewLayout,
    pub selected_files: Vec<String>,
}

impl MultiDiffToggle {
    /// Toggles between single-file and multi-file diff layouts.
    pub fn toggle(&mut self) -> DiffViewLayout {
        self.layout = match self.layout {
            DiffViewLayout::SingleFile => DiffViewLayout::MultiFile,
            DiffViewLayout::MultiFile => DiffViewLayout::SingleFile,
        };
        self.layout
    }
}

/// Commit node inside [`ScmGraphModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScmGraphCommit {
    pub oid: String,
    pub short_message: String,
    pub author: String,
    pub parents: Vec<String>,
    pub refs: Vec<String>,
    pub lane: u16,
}

/// Commit DAG graph model with lane assignment and text filtering (`FF-151`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScmGraphModel {
    commits: Vec<ScmGraphCommit>,
    filter: String,
}

impl ScmGraphModel {
    /// Loads commits capped at [`MAX_SCM_GRAPH_COMMITS`] and assigns deterministic graph lanes.
    pub fn set_commits(&mut self, mut commits: Vec<ScmGraphCommit>) {
        commits.truncate(MAX_SCM_GRAPH_COMMITS);
        let mut active_lanes: Vec<String> = Vec::new();
        for c in &mut commits {
            let lane = if let Some(pos) = active_lanes.iter().position(|id| id == &c.oid) {
                pos
            } else {
                active_lanes.push(c.oid.clone());
                active_lanes.len() - 1
            };
            c.lane = lane as u16;
            if let Some(first_parent) = c.parents.first() {
                if let Some(slot) = active_lanes.get_mut(lane) {
                    *slot = first_parent.clone();
                }
            } else if lane < active_lanes.len() {
                active_lanes.remove(lane);
            }
            for extra in c.parents.iter().skip(1) {
                if !active_lanes.contains(extra) {
                    active_lanes.push(extra.clone());
                }
            }
        }
        self.commits = commits;
    }

    /// Updates graph filter query (matches OID, message, author, or ref names).
    pub fn set_filter(&mut self, query: impl Into<String>) {
        self.filter = query.into();
    }

    /// Returns filtered commits in topological order.
    pub fn visible_commits(&self) -> Vec<&ScmGraphCommit> {
        let q = self.filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.commits.iter().collect();
        }
        self.commits
            .iter()
            .filter(|c| {
                c.oid.to_ascii_lowercase().contains(&q)
                    || c.short_message.to_ascii_lowercase().contains(&q)
                    || c.author.to_ascii_lowercase().contains(&q)
                    || c.refs.iter().any(|r| r.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }
}

/// Source kind of an entry in [`FileTimelineModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimelineSource {
    GitCommit,
    LocalHistory,
}

/// Unified Git + local history timeline entry (`FF-151`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub id: String,
    pub source: TimelineSource,
    pub label: String,
    pub content: String,
}

/// Unified file timeline supporting diff preview and snapshot restore.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileTimelineModel {
    entries: Vec<TimelineEntry>,
    selected_id: Option<String>,
}

impl FileTimelineModel {
    /// Rebuilds timeline entries combining Git commit snapshots and [`LocalHistoryRing`].
    pub fn rebuild(&mut self, git_entries: Vec<TimelineEntry>, local_history: &LocalHistoryRing) {
        self.entries.clear();
        for snap in local_history.list().into_iter().rev() {
            if self.entries.len() >= MAX_TIMELINE_ENTRIES {
                break;
            }
            self.entries.push(TimelineEntry {
                id: format!("local:{}", snap.id),
                source: TimelineSource::LocalHistory,
                label: snap.label.clone(),
                content: snap.text.clone(),
            });
        }
        for entry in git_entries {
            if self.entries.len() >= MAX_TIMELINE_ENTRIES {
                break;
            }
            self.entries.push(entry);
        }
    }

    /// Returns all timeline entries.
    pub fn entries(&self) -> &[TimelineEntry] {
        &self.entries
    }

    /// Selects a timeline entry for diff preview or restore.
    pub fn select(&mut self, id: &str) -> bool {
        if self.entries.iter().any(|e| e.id == id) {
            self.selected_id = Some(id.to_owned());
            true
        } else {
            false
        }
    }

    /// Returns the content of `id` when present (for restoring or diffing).
    pub fn content_for(&self, id: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.content.as_str())
    }
}

/// Per-document IDE editor session wrapping converged `srx-editor::EditorSession`
/// (`FF-145`, `FF-146`, `FF-151`, `FF-175`).
#[derive(Debug, Clone)]
pub struct IdeBufferSession {
    pub path: String,
    pub buffer: RopeBuffer,
    pub session: EditorSession,
    pub auto_save: AutoSavePolicy,
    pub read_only: ReadOnlyGuard,
    pub local_history: LocalHistoryRing,
    pub find_options: BufferFindOptions,
    pub find_matches: Vec<BufferFindMatch>,
    pub active_match: usize,
    pub folds: FoldState,
    pub heights: FenwickHeightIndex,
    pub wrap_mode: WrapMode,
    pub active_snippet: Option<SnippetSession>,
    pub merge_doc: Option<ThreeWayMergeDoc>,
    pub quick_diff: QuickDiffGutter,
    base_snapshot: String,
    cursors: MultiCursorState,
    edit_ts_seq: u64,
}

fn buffer_text(buf: &RopeBuffer) -> String {
    buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
        .unwrap_or_default()
}

impl IdeBufferSession {
    /// Creates an editor session seeded with `text`.
    pub fn new(path: impl Into<String>, text: &str) -> Self {
        let buffer = RopeBuffer::from_str(text);
        let session = EditorSession::new(
            buffer.clone(),
            16 * 1024 * 1024,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            20,
        );
        let line_count = usize::try_from(buffer.len_lines()).unwrap_or(1).max(1);
        let mut folds = FoldState::new();
        let mut local_history = LocalHistoryRing::new();
        if !session.is_large_file_fallback() {
            folds.set_ranges(compute_indent_folds(&buffer, 4));
            let _ = local_history.record_snapshot(buffer.rev(), "initial", text);
        }
        let heights = FenwickHeightIndex::new(line_count, 20);
        Self {
            path: path.into(),
            buffer,
            session,
            auto_save: AutoSavePolicy::Off,
            read_only: ReadOnlyGuard::default(),
            local_history,
            find_options: BufferFindOptions::default(),
            find_matches: Vec::new(),
            active_match: 0,
            folds,
            heights,
            wrap_mode: WrapMode::Off,
            active_snippet: None,
            merge_doc: None,
            quick_diff: QuickDiffGutter::default(),
            base_snapshot: text.to_owned(),
            cursors: MultiCursorState::new(CursorSelection::caret(CharOffset(0))),
            edit_ts_seq: 1,
        }
    }

    /// Creates an editor session from an existing [`EditorDocument`].
    pub fn from_editor_document(doc: &EditorDocument) -> Self {
        let text = buffer_text(&doc.buffer);
        Self::new(doc.rel_path.clone(), &text)
    }

    /// Applies an atomic edit through `EditorSession`, honoring `ReadOnlyGuard`.
    pub fn apply_edit(
        &mut self,
        start: ByteOffset,
        end: ByteOffset,
        replacement: impl Into<String>,
        label: Option<String>,
    ) -> Result<BufferRev, SurfaceError> {
        if self.read_only.locked {
            return Err(SurfaceError::Platform("buffer is read-only".to_owned()));
        }
        let edit = TextEdit {
            range: start..end,
            replacement: replacement.into(),
        };
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session.cursors = self.cursors.clone();
        let rev = self
            .session
            .apply_edits(
                label.unwrap_or_else(|| "edit".to_owned()),
                vec![edit],
                self.cursors.clone(),
                ts,
                false,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.buffer = self.session.buffer.clone();
        self.cursors = self.session.cursors.clone();
        self.after_buffer_change();
        Ok(rev)
    }

    /// Undoes the last edit transaction, honoring `ReadOnlyGuard` (`#432`).
    pub fn undo(&mut self) -> Result<bool, SurfaceError> {
        if self.read_only.locked {
            return Err(SurfaceError::Platform("buffer is read-only".to_owned()));
        }
        let changed = self
            .session
            .undo()
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.buffer = self.session.buffer.clone();
            self.cursors = self.session.cursors.clone();
            self.after_buffer_change();
        }
        Ok(changed)
    }

    /// Redoes the next undone edit transaction, honoring `ReadOnlyGuard` (`#432`).
    pub fn redo(&mut self) -> Result<bool, SurfaceError> {
        if self.read_only.locked {
            return Err(SurfaceError::Platform("buffer is read-only".to_owned()));
        }
        let changed = self
            .session
            .redo()
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.buffer = self.session.buffer.clone();
            self.cursors = self.session.cursors.clone();
            self.after_buffer_change();
        }
        Ok(changed)
    }

    /// Steps back one cursor selection snapshot without changing buffer text.
    pub fn soft_undo(&mut self) -> bool {
        let changed = self.session.soft_undo();
        if changed {
            self.cursors = self.session.cursors.clone();
        }
        changed
    }

    /// Steps forward one cursor selection snapshot without changing buffer text.
    pub fn soft_redo(&mut self) -> bool {
        let changed = self.session.soft_redo();
        if changed {
            self.cursors = self.session.cursors.clone();
        }
        changed
    }

    /// Toggles a bookmark on `line` and returns `true` when added.
    pub fn toggle_bookmark(&mut self, line: u32) -> bool {
        let byte = self
            .buffer
            .line_byte_range(line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        self.session.bookmarks.toggle(byte)
    }

    /// Returns the next bookmarked line after `current_line`, wrapping when needed.
    pub fn next_bookmark(&self, current_line: u32) -> Option<u32> {
        let byte = self
            .buffer
            .line_byte_range(current_line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let anchor = self.session.bookmarks.next_after(byte)?;
        self.buffer
            .byte_to_line(anchor.offset)
            .ok()
            .and_then(|ln| u32::try_from(ln).ok())
    }

    /// Returns the previous bookmarked line before `current_line`, wrapping when needed.
    pub fn prev_bookmark(&self, current_line: u32) -> Option<u32> {
        let byte = self
            .buffer
            .line_byte_range(current_line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let anchor = self.session.bookmarks.prev_before(byte)?;
        self.buffer
            .byte_to_line(anchor.offset)
            .ok()
            .and_then(|ln| u32::try_from(ln).ok())
    }

    /// Returns `true` when the active buffer falls back to viewport-only large-file mode.
    pub fn is_large_file_mode(&self) -> bool {
        self.session.is_large_file_fallback()
    }

    /// Runs linear-time regex find across the buffer and updates `find_matches`.
    pub fn find_regex(&mut self, pattern: &str, case_sensitive: bool) -> Result<usize, FindError> {
        let matches = find_regex_in_buffer(
            &self.buffer,
            pattern,
            case_sensitive,
            self.find_options.max_matches.max(1),
        )?;
        self.find_matches = matches;
        self.active_match = 0;
        Ok(self.find_matches.len())
    }

    /// Runs linear-time regex replace-all atomically through `EditorSession`.
    pub fn replace_regex_all(
        &mut self,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Result<usize, FindError> {
        if self.read_only.locked {
            return Err(FindError::InvalidRegex("buffer is read-only".to_owned()));
        }
        let edits = build_regex_replace_edits(
            &self.buffer,
            pattern,
            replacement,
            case_sensitive,
            MAX_REPLACE_EXPANDED_DESKTOP_BYTES,
        )?;
        let count = edits.len();
        if count > 0 {
            let ts = self.edit_ts_seq;
            self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
            self.session.cursors = self.cursors.clone();
            let _ = self
                .session
                .apply_edits("regex-replace-all", edits, self.cursors.clone(), ts, false)
                .map_err(|e| FindError::InvalidRegex(e.to_string()))?;
            self.buffer = self.session.buffer.clone();
            self.cursors = self.session.cursors.clone();
            self.after_buffer_change();
        }
        self.find_matches.clear();
        self.active_match = 0;
        Ok(count)
    }

    /// Runs in-buffer find and refreshes `find_matches`.
    pub fn find(
        &mut self,
        query: impl Into<String>,
        case_sensitive: bool,
        whole_word: bool,
    ) -> usize {
        self.find_options.query = query.into();
        self.find_options.case_sensitive = case_sensitive;
        self.find_options.whole_word = whole_word;
        self.find_matches = find_in_buffer(&self.buffer, &self.find_options);
        self.active_match = 0;
        self.find_matches.len()
    }

    /// Replaces all current matches atomically through `EditorSession`.
    pub fn replace_all(
        &mut self,
        replacement: &str,
        preserve_case: bool,
    ) -> Result<usize, SurfaceError> {
        if self.read_only.locked {
            return Err(SurfaceError::Platform("buffer is read-only".to_owned()));
        }
        let edits =
            build_replace_edits(&self.buffer, &self.find_matches, replacement, preserve_case);
        let count = edits.len();
        if count > 0 {
            let ts = self.edit_ts_seq;
            self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
            self.session.cursors = self.cursors.clone();
            self.session
                .apply_edits("replace-all", edits, self.cursors.clone(), ts, false)
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            self.buffer = self.session.buffer.clone();
            self.cursors = self.session.cursors.clone();
            self.after_buffer_change();
        }
        self.find_matches.clear();
        self.active_match = 0;
        Ok(count)
    }

    /// Refreshes indent folds and syncs collapsed heights into `FenwickHeightIndex`.
    pub fn toggle_fold(&mut self, start_line: u32) -> bool {
        let collapsed = self.folds.toggle(start_line);
        self.sync_heights();
        collapsed
    }

    /// Returns bracket colorization spans for the full buffer.
    pub fn bracket_spans(&self) -> Vec<BracketSpan> {
        let text = buffer_text(&self.buffer);
        compute_bracket_colorization(&text)
    }

    /// Returns matching bracket pair at `cursor_byte`.
    pub fn match_bracket(&self, cursor_byte: ByteOffset) -> Option<BracketPairMatch> {
        let text = buffer_text(&self.buffer);
        match_bracket_at(&text, cursor_byte)
    }

    /// Computes grapheme-safe wrapped line segments for `line_idx`.
    pub fn wrapped_line(&self, line_idx: usize) -> Vec<VisualLineSegment> {
        let line = self.buffer.line_utf8(line_idx as u64).unwrap_or_default();
        let max_cols = match self.wrap_mode {
            WrapMode::Off => u32::MAX,
            WrapMode::ViewportColumns(c) | WrapMode::BoundedColumns(c) => c,
        };
        compute_wrapped_lines(&line, line_idx as u32, ByteOffset(0), max_cols)
    }

    /// Returns sticky scroll headers enclosing `top_line`.
    pub fn sticky_headers(&self, top_line: u32) -> Vec<StickyHeader> {
        let ranges: Vec<FoldRange> = self.folds.ranges();
        compute_sticky_headers(&self.buffer, &ranges, top_line, MAX_STICKY_HEADERS)
    }

    /// Returns a bounded minimap slice starting at `start_line`.
    pub fn minimap_slice(&self, start_line: u32, max_lines: u32) -> Vec<MinimapRow> {
        compute_minimap_slice(&self.buffer, start_line, max_lines)
    }

    /// Expands a snippet template into an active [`SnippetSession`].
    pub fn start_snippet(&mut self, template: &str, ctx: &SnippetContext) -> &SnippetSession {
        let expanded = expand_snippet(template, ByteOffset(0), ctx);
        self.active_snippet = Some(SnippetSession::from_expanded(expanded));
        self.active_snippet
            .as_ref()
            .unwrap_or_else(|| unreachable!())
    }

    /// Scans the buffer for invisible BiDi and suspicious control characters.
    pub fn scan_suspicious(&self, max_spans: usize) -> Vec<SuspiciousCharSpan> {
        let text = buffer_text(&self.buffer);
        scan_suspicious_chars(&text, max_spans)
    }

    /// Opens a 3-way merge view comparing `base`, `ours`, and `theirs`.
    pub fn open_three_way_merge(&mut self, base: &str, ours: &str, theirs: &str) {
        self.merge_doc = Some(compute_three_way_merge(base, ours, theirs));
    }

    /// Resolves conflict `conflict_id` inside the active 3-way merge doc.
    pub fn resolve_merge_conflict(
        &mut self,
        conflict_id: u32,
        resolution: MergeResolution,
    ) -> bool {
        let Some(doc) = self.merge_doc.as_mut() else {
            return false;
        };
        doc.resolve_conflict(conflict_id, resolution)
    }

    /// Returns `(conflict_id, line_0based)` entries for unresolved 3-way merge conflicts.
    pub fn unresolved_conflict_lines(&self) -> Vec<(u32, usize)> {
        let Some(doc) = self.merge_doc.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut line_idx: usize = 0;
        for region in &doc.regions {
            match region {
                srx_editor::MergeRegion::Clean { lines } => {
                    line_idx = line_idx.saturating_add(lines.len());
                }
                srx_editor::MergeRegion::Conflict {
                    id,
                    base,
                    ours,
                    theirs,
                    resolution,
                } => match resolution {
                    MergeResolution::Unresolved => {
                        out.push((*id, line_idx));
                        line_idx = line_idx
                            .saturating_add(4)
                            .saturating_add(ours.len())
                            .saturating_add(base.len())
                            .saturating_add(theirs.len());
                    }
                    MergeResolution::Ours => {
                        line_idx = line_idx.saturating_add(ours.len());
                    }
                    MergeResolution::Theirs => {
                        line_idx = line_idx.saturating_add(theirs.len());
                    }
                    MergeResolution::BothOursFirst | MergeResolution::BothTheirsFirst => {
                        line_idx = line_idx
                            .saturating_add(ours.len())
                            .saturating_add(theirs.len());
                    }
                    MergeResolution::Base => {
                        line_idx = line_idx.saturating_add(base.len());
                    }
                    MergeResolution::Custom(text) => {
                        line_idx = line_idx.saturating_add(text.lines().count());
                    }
                },
            }
        }
        out
    }

    /// Returns the base (`HEAD`) snapshot text used for Quick Diff calculations.
    pub fn base_snapshot(&self) -> &str {
        &self.base_snapshot
    }

    /// Returns a bounded, sanitized inline diff preview for the hunk covering `line_1based`.
    pub fn hunk_preview_at_line(
        &self,
        rel_path: &str,
        current_text: &str,
        line_1based: usize,
    ) -> Option<InlineHunkPreview> {
        let report = compute_line_diff(&self.base_snapshot, current_text);
        let target = u32::try_from(line_1based).unwrap_or(u32::MAX);
        let hunk = report.hunks.iter().find(|h| {
            if h.new_count == 0 {
                h.new_start.max(1) == target || h.new_start == target
            } else {
                target >= h.new_start && target < h.new_start.saturating_add(h.new_count)
            }
        })?;
        let sanitize = |raw: &str| -> String {
            raw.chars()
                .filter(|c| !c.is_control() && !srx_proto::is_invisible_format(*c))
                .take(256)
                .collect()
        };
        let mut deleted_lines = Vec::new();
        let mut added_lines = Vec::new();
        for line in &hunk.lines {
            match line.op {
                DiffOp::Delete if deleted_lines.len() < 24 => {
                    deleted_lines.push(sanitize(&line.text));
                }
                DiffOp::Insert if added_lines.len() < 24 => {
                    added_lines.push(sanitize(&line.text));
                }
                _ => {}
            }
        }
        Some(InlineHunkPreview {
            rel_path: rel_path.to_owned(),
            anchor_line_1based: hunk.new_start.max(1),
            old_start: hunk.old_start,
            new_start: hunk.new_start,
            deleted_lines,
            added_lines,
        })
    }

    /// Reverts the single diff hunk covering `line_1based` back to `base_snapshot`.
    pub fn revert_hunk_at_line(
        &mut self,
        current_text: &str,
        line_1based: usize,
    ) -> Option<String> {
        let report = compute_line_diff(&self.base_snapshot, current_text);
        let target = u32::try_from(line_1based).unwrap_or(u32::MAX);
        let hunk = report.hunks.iter().find(|h| {
            if h.new_count == 0 {
                h.new_start.max(1) == target || h.new_start == target
            } else {
                target >= h.new_start && target < h.new_start.saturating_add(h.new_count)
            }
        })?;
        let new_lines: Vec<&str> = current_text.lines().collect();
        let has_trailing_nl = current_text.ends_with('\n') || self.base_snapshot.ends_with('\n');
        let start = (hunk.new_start.saturating_sub(1) as usize).min(new_lines.len());
        let end = start
            .saturating_add(hunk.new_count as usize)
            .min(new_lines.len());
        let restored: Vec<&str> = hunk
            .lines
            .iter()
            .filter(|l| l.op == DiffOp::Delete)
            .map(|l| l.text.as_str())
            .collect();
        let mut out_lines: Vec<&str> =
            Vec::with_capacity(new_lines.len().saturating_add(restored.len()));
        out_lines.extend_from_slice(&new_lines[..start]);
        out_lines.extend_from_slice(&restored);
        out_lines.extend_from_slice(&new_lines[end..]);
        let mut reverted = out_lines.join("\n");
        if has_trailing_nl && !out_lines.is_empty() {
            reverted.push('\n');
        }
        self.quick_diff = QuickDiffGutter::compute(&self.base_snapshot, &reverted);
        Some(reverted)
    }

    /// Recomputes Quick Diff gutter against `base_text`.
    pub fn update_quick_diff(&mut self, base_text: &str) {
        self.base_snapshot = base_text.to_owned();
        let current = buffer_text(&self.buffer);
        self.quick_diff = QuickDiffGutter::compute(base_text, &current);
    }

    /// Records a local history snapshot of current text.
    pub fn record_snapshot(&mut self, label: impl Into<String>) -> Option<u64> {
        let rev = self.buffer.rev();
        let text = buffer_text(&self.buffer);
        self.local_history.record_snapshot(rev, label, text)
    }

    /// Records a local history snapshot using explicit `text` content.
    pub fn record_snapshot_text(&mut self, label: impl Into<String>, text: &str) -> Option<u64> {
        self.local_history
            .record_snapshot(self.buffer.rev(), label, text.to_owned())
    }

    /// Restores the buffer from a local history snapshot ID and returns the restored text.
    pub fn restore_snapshot(&mut self, id: u64) -> Option<String> {
        let text = self.local_history.get(id)?.text.clone();
        self.buffer = RopeBuffer::from_str(&text);
        self.after_buffer_change();
        Some(text)
    }

    fn after_buffer_change(&mut self) {
        if self.session.is_large_file_fallback() {
            return;
        }
        self.folds.set_ranges(compute_indent_folds(&self.buffer, 4));
        self.sync_heights();
        let current = buffer_text(&self.buffer);
        self.quick_diff = QuickDiffGutter::compute(&self.base_snapshot, &current);
    }

    fn sync_heights(&mut self) {
        let line_count = usize::try_from(self.buffer.len_lines()).unwrap_or(1).max(1);
        let mut next = FenwickHeightIndex::new(line_count, 20);
        for ln in 0..line_count {
            if self.folds.is_line_hidden(ln as u32) {
                next.set_block_height(ln as u64, 0);
            }
        }
        self.heights = next;
    }
}

/// Maximum open IDE buffer sessions retained in [`IdeWorkbenchController`] (`#432`).
pub const MAX_OPEN_BUFFERS: usize = 256;

/// High-level IDE action dispatched through `DesktopShell::dispatch_ide_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdeAction {
    OpenFile {
        group_id: EditorGroupId,
        path: String,
        title: String,
        content: String,
        preview: bool,
    },
    SplitGroup {
        axis: SplitAxis,
    },
    TogglePinActiveTab,
    SetSecondarySideBar {
        visible: bool,
    },
    SetBottomPanel {
        visible: bool,
        tab: BottomPanelTab,
    },
    SetBreadcrumbs {
        items: Vec<BreadcrumbItem>,
    },
    ToggleZenMode,
    SetCenteredLayout {
        enabled: bool,
        max_width_px: u16,
    },
    SaveNamedLayout {
        name: String,
    },
    SetPaletteQuery {
        query: String,
    },
    BufferEdit {
        path: String,
        start: ByteOffset,
        end: ByteOffset,
        replacement: String,
    },
    BufferUndo {
        path: String,
    },
    BufferRedo {
        path: String,
    },
    BufferFind {
        path: String,
        query: String,
        case_sensitive: bool,
        whole_word: bool,
    },
    BufferReplaceAll {
        path: String,
        replacement: String,
        preserve_case: bool,
    },
    ToggleFold {
        path: String,
        start_line: u32,
    },
    OpenThreeWayMerge {
        path: String,
        base: String,
        ours: String,
        theirs: String,
    },
    ResolveMergeConflict {
        path: String,
        conflict_id: u32,
        resolution: MergeResolution,
    },
    ToggleMultiDiff,
    UpdateLspDiagnostics {
        items: Vec<LspOverlayDiagnostic>,
    },
    UpdateScmGraph {
        commits: Vec<ScmGraphCommit>,
    },
    RestoreNamedLayout {
        name: String,
    },
    DeleteNamedLayout {
        name: String,
    },
    RestoreTimelineEntry {
        path: String,
        entry_id: String,
    },
}

impl IdeAction {
    /// Returns `true` when this action mutates workspace or workbench state (denied in TV kiosk).
    pub const fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::SetPaletteQuery { .. } | Self::BufferFind { .. } | Self::ToggleMultiDiff
        )
    }

    /// Returns the single [`PartRegion`] dirtied by this action (`0` uninvolved redraws).
    pub const fn target_region(&self) -> PartRegion {
        match self {
            Self::OpenFile { .. }
            | Self::SplitGroup { .. }
            | Self::TogglePinActiveTab
            | Self::SetBreadcrumbs { .. }
            | Self::ToggleZenMode
            | Self::SetCenteredLayout { .. }
            | Self::SaveNamedLayout { .. }
            | Self::RestoreNamedLayout { .. }
            | Self::DeleteNamedLayout { .. }
            | Self::BufferEdit { .. }
            | Self::BufferUndo { .. }
            | Self::BufferRedo { .. }
            | Self::BufferFind { .. }
            | Self::BufferReplaceAll { .. }
            | Self::ToggleFold { .. }
            | Self::OpenThreeWayMerge { .. }
            | Self::ResolveMergeConflict { .. }
            | Self::RestoreTimelineEntry { .. } => PartRegion::MainStage,
            Self::SetSecondarySideBar { .. } | Self::UpdateScmGraph { .. } => {
                PartRegion::WorkspaceRail
            }
            Self::SetBottomPanel { .. } | Self::UpdateLspDiagnostics { .. } => {
                PartRegion::TerminalDock
            }
            Self::SetPaletteQuery { .. } => PartRegion::TopBar,
            Self::ToggleMultiDiff => PartRegion::DiffDrawer,
        }
    }
}

/// Complete pure-Rust RSCode IDE workbench controller mounted inside `DesktopShell`.
#[derive(Debug, Clone)]
pub struct IdeWorkbenchController {
    pub grid: EditorGrid,
    pub secondary_sidebar: SecondarySideBarState,
    pub bottom_panel: BottomPanelState,
    pub breadcrumbs: BreadcrumbTrail,
    pub zen_mode: ZenModeState,
    pub centered_layout: CenteredLayoutState,
    pub named_layouts: NamedLayoutRegistry,
    pub menu_bar: Vec<MenuBarSection>,
    pub context_menu: Option<ContextMenuState>,
    pub quick_input: QuickInputState,
    pub settings_search: SettingsSearchModel,
    pub keybindings_editor: KeybindingEditorModel,
    pub i18n: I18nCatalog,
    pub lsp_overlay: LspOverlayState,
    pub protocols: srx_proto::ProtocolSurfaceState,
    pub multi_diff: MultiDiffToggle,
    pub scm_graph: ScmGraphModel,
    pub timeline: FileTimelineModel,
    pub buffers: BTreeMap<String, IdeBufferSession>,
    pub distraction_free: bool,
    pub minimap_visible: bool,
    pub macro_recording: bool,
    pub goto_preview_query: Option<CompoundGotoQuery>,
}

impl Default for IdeWorkbenchController {
    fn default() -> Self {
        Self::new()
    }
}

impl IdeWorkbenchController {
    /// Creates a new IDE workbench controller with default panels and English i18n catalog.
    pub fn new() -> Self {
        Self {
            grid: EditorGrid::new(),
            secondary_sidebar: SecondarySideBarState::default(),
            bottom_panel: BottomPanelState::default(),
            breadcrumbs: BreadcrumbTrail::default(),
            zen_mode: ZenModeState::default(),
            centered_layout: CenteredLayoutState::default(),
            named_layouts: NamedLayoutRegistry::default(),
            menu_bar: Vec::new(),
            context_menu: None,
            quick_input: QuickInputState::new(),
            settings_search: SettingsSearchModel::default(),
            keybindings_editor: KeybindingEditorModel::default(),
            i18n: I18nCatalog::new(),
            lsp_overlay: LspOverlayState::default(),
            protocols: srx_proto::ProtocolSurfaceState::default(),
            multi_diff: MultiDiffToggle::default(),
            scm_graph: ScmGraphModel::default(),
            timeline: FileTimelineModel::default(),
            buffers: BTreeMap::new(),
            distraction_free: false,
            minimap_visible: true,
            macro_recording: false,
            goto_preview_query: None,
        }
    }

    /// Replaces projected protocol surface state with a sanitized snapshot and syncs LSP overlays.
    pub fn apply_protocol_surface_snapshot(&mut self, state: srx_proto::ProtocolSurfaceState) {
        self.protocols = srx_proto::ProtocolSurfaceState::sanitized_from(state);
        self.lsp_overlay.diagnostics.clear();
        for diag in &self.protocols.lsp_diags {
            self.lsp_overlay.ingest_protocol_lsp_diag(diag);
        }
    }

    /// Passively imports a `.sublime-keymap` JSONC document into `ImportReport`.
    pub fn import_sublime_keymap(
        &self,
        raw_jsonc: &str,
    ) -> Result<(Vec<srx_kit::KeybindingRule>, srx_kit::ImportReport), SurfaceError> {
        srx_kit::import_sublime_keymap_jsonc(raw_jsonc)
            .map_err(|e| SurfaceError::Platform(format!("sublime keymap import failed: {e}")))
    }

    /// Passively imports safe `.sublime-project` folders and settings into `ImportReport`.
    pub fn import_sublime_project(
        &self,
        raw_jsonc: &str,
        project_root: &str,
        allow_external_roots: bool,
    ) -> Result<srx_kit::sublime::ImportedSublimeProject, SurfaceError> {
        srx_kit::import_sublime_project_jsonc(raw_jsonc, project_root, allow_external_roots)
            .map_err(|e| SurfaceError::Platform(format!("sublime project import failed: {e}")))
    }

    /// Passively imports a `.sublime-snippet` XML document without DTD or XXE expansion.
    pub fn import_sublime_snippet(
        &self,
        raw_xml: &str,
    ) -> Result<(srx_kit::SublimeSnippet, srx_kit::ImportReport), SurfaceError> {
        srx_kit::import_sublime_snippet_xml(raw_xml)
            .map_err(|e| SurfaceError::Platform(format!("sublime snippet import failed: {e}")))
    }

    /// Passively imports a `.sublime-color-scheme` JSONC document with WCAG AA validation.
    pub fn import_sublime_color_scheme(
        &self,
        raw_jsonc: &str,
    ) -> Result<(srx_kit::SublimeColorScheme, srx_kit::ImportReport), SurfaceError> {
        srx_kit::import_sublime_color_scheme_jsonc(raw_jsonc)
            .map_err(|e| SurfaceError::Platform(format!("sublime color scheme import failed: {e}")))
    }

    /// Executes an [`IdeAction`] against this controller.
    pub fn apply(&mut self, action: IdeAction) -> Result<(), SurfaceError> {
        match action {
            IdeAction::OpenFile {
                group_id,
                path,
                title,
                content,
                preview,
            } => {
                if !self.buffers.contains_key(&path) && self.buffers.len() >= MAX_OPEN_BUFFERS {
                    return Err(SurfaceError::Platform(format!(
                        "open buffer cap exceeded ({MAX_OPEN_BUFFERS})"
                    )));
                }
                self.grid.open_tab(group_id, path.clone(), title, preview)?;
                self.buffers
                    .entry(path.clone())
                    .or_insert_with(|| IdeBufferSession::new(path, &content));
            }
            IdeAction::SplitGroup { axis } => {
                let active = self.grid.active_group_id();
                let _ = self.grid.split_group(active, axis)?;
            }
            IdeAction::TogglePinActiveTab => {
                if let Some((tab_id, pinned)) = self.grid.active_tab().map(|t| (t.id, t.pinned)) {
                    let _ = self.grid.pin_tab(tab_id, !pinned);
                }
            }
            IdeAction::SetSecondarySideBar { visible } => {
                self.secondary_sidebar.visible = visible;
            }
            IdeAction::SetBottomPanel { visible, tab } => {
                self.bottom_panel.visible = visible;
                self.bottom_panel.active_tab = tab;
            }
            IdeAction::SetBreadcrumbs { items } => {
                self.breadcrumbs.set_items(items);
            }
            IdeAction::ToggleZenMode => {
                if self.zen_mode.active {
                    if let Some(snap) = self.zen_mode.exit() {
                        self.secondary_sidebar.visible = snap.secondary_sidebar;
                        self.bottom_panel.visible = snap.bottom_panel;
                    }
                } else {
                    let snap = self.zen_mode.enter(ZenModeSnapshot {
                        primary_sidebar: true,
                        secondary_sidebar: self.secondary_sidebar.visible,
                        bottom_panel: self.bottom_panel.visible,
                        status_bar: true,
                        activity_bar: true,
                    });
                    self.secondary_sidebar.visible = snap.secondary_sidebar;
                    self.bottom_panel.visible = snap.bottom_panel;
                }
            }
            IdeAction::SetCenteredLayout {
                enabled,
                max_width_px,
            } => {
                self.centered_layout.enabled = enabled;
                self.centered_layout.max_editor_width_px = max_width_px.max(400);
            }
            IdeAction::SaveNamedLayout { name } => {
                self.named_layouts.save(NamedLayout {
                    name,
                    primary_sidebar: true,
                    secondary_sidebar: self.secondary_sidebar.visible,
                    bottom_panel: self.bottom_panel.visible,
                    bottom_tab: self.bottom_panel.active_tab,
                    centered: self.centered_layout.enabled,
                    group_count: self.grid.groups().len() as u16,
                })?;
            }
            IdeAction::RestoreNamedLayout { name } => {
                let layout = self.named_layouts.get(&name).cloned().ok_or_else(|| {
                    SurfaceError::Platform(format!("named layout not found: {name}"))
                })?;
                self.secondary_sidebar.visible = layout.secondary_sidebar;
                self.bottom_panel.visible = layout.bottom_panel;
                self.bottom_panel.active_tab = layout.bottom_tab;
                self.centered_layout.enabled = layout.centered;
            }
            IdeAction::DeleteNamedLayout { name } => {
                if !self.named_layouts.delete(&name) {
                    return Err(SurfaceError::Platform(format!(
                        "named layout not found: {name}"
                    )));
                }
            }
            IdeAction::SetPaletteQuery { query } => {
                self.quick_input.set_query(query);
            }
            IdeAction::BufferEdit {
                path,
                start,
                end,
                replacement,
            } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.apply_edit(start, end, replacement, None)?;
            }
            IdeAction::BufferUndo { path } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.undo()?;
            }
            IdeAction::BufferRedo { path } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.redo()?;
            }
            IdeAction::BufferFind {
                path,
                query,
                case_sensitive,
                whole_word,
            } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.find(query, case_sensitive, whole_word);
            }
            IdeAction::BufferReplaceAll {
                path,
                replacement,
                preserve_case,
            } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.replace_all(&replacement, preserve_case)?;
            }
            IdeAction::ToggleFold { path, start_line } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.toggle_fold(start_line);
            }
            IdeAction::OpenThreeWayMerge {
                path,
                base,
                ours,
                theirs,
            } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                session.open_three_way_merge(&base, &ours, &theirs);
            }
            IdeAction::ResolveMergeConflict {
                path,
                conflict_id,
                resolution,
            } => {
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let _ = session.resolve_merge_conflict(conflict_id, resolution);
            }
            IdeAction::ToggleMultiDiff => {
                let _ = self.multi_diff.toggle();
            }
            IdeAction::UpdateLspDiagnostics { items } => {
                self.lsp_overlay.set_diagnostics(items);
            }
            IdeAction::UpdateScmGraph { commits } => {
                self.scm_graph.set_commits(commits);
            }
            IdeAction::RestoreTimelineEntry { path, entry_id } => {
                let content = self
                    .timeline
                    .content_for(&entry_id)
                    .ok_or_else(|| {
                        SurfaceError::Platform(format!("timeline entry missing: {entry_id}"))
                    })?
                    .to_owned();
                let session = self
                    .buffers
                    .get_mut(&path)
                    .ok_or_else(|| SurfaceError::Platform(format!("buffer not open: {path}")))?;
                let end = session.buffer.len_bytes();
                let _ = session.apply_edit(
                    ByteOffset(0),
                    end,
                    content,
                    Some(format!("restore:{entry_id}")),
                )?;
            }
        }
        Ok(())
    }
}

/// Formats desktop IDE panel lines for projected A2A, AG-UI, and LSP protocol state.
#[must_use]
pub fn format_protocol_panel_lines(state: &srx_proto::ProtocolSurfaceState) -> Vec<String> {
    let mut lines = vec![format!(
        "Protocols: a2a={} ag_ui={} lsp={}",
        state.a2a_tasks.len(),
        state.ag_ui_events.len(),
        state.lsp_diags.len()
    )];
    for task in &state.a2a_tasks {
        lines.push(format!(
            "A2A {} [{} | UntrustedExternal] {}",
            task.id,
            task.status.as_label(),
            task.summary
        ));
    }
    for diag in &state.lsp_diags {
        lines.push(format!(
            "LSP sev={} {}:{}:{} {}",
            diag.severity, diag.uri, diag.line, diag.character, diag.message
        ));
    }
    lines
}

#[cfg(test)]
mod sublime_ide_tests {
    use super::*;

    #[test]
    fn ide_buffer_session_converges_regex_bookmarks_and_soft_undo() {
        let mut s = IdeBufferSession::new("demo.rs", "alpha 123\nbeta 456\ngamma\n");
        assert!(!s.is_large_file_mode());

        let found = match s.find_regex(r"[0-9]+", false) {
            Ok(n) => n,
            Err(err) => panic!("find_regex failed: {err}"),
        };
        assert_eq!(found, 2);

        let replaced = match s.replace_regex_all(r"([0-9]+)", "#$1", false) {
            Ok(n) => n,
            Err(err) => panic!("replace_regex_all failed: {err}"),
        };
        assert_eq!(replaced, 2);
        let text = buffer_text(&s.buffer);
        assert!(text.contains("alpha #123"));
        assert!(text.contains("beta #456"));

        assert!(s.undo().unwrap_or(false));
        assert!(buffer_text(&s.buffer).contains("alpha 123"));
        assert!(s.redo().unwrap_or(false));
        assert!(buffer_text(&s.buffer).contains("alpha #123"));

        assert!(s.toggle_bookmark(0));
        assert!(s.toggle_bookmark(2));
        assert_eq!(s.next_bookmark(0), Some(2));
        assert_eq!(s.prev_bookmark(2), Some(0));

        assert!(s.soft_undo());
        assert!(s.soft_redo());
    }

    #[test]
    fn ide_read_only_undo_redo_buffer_cap_and_completion_cursor_432() {
        let mut s = IdeBufferSession::new("ro.rs", "hello");
        assert!(
            s.apply_edit(ByteOffset(0), ByteOffset(5), "world", None)
                .is_ok()
        );
        s.read_only.locked = true;
        assert!(s.undo().is_err());
        assert!(s.redo().is_err());
        assert_eq!(buffer_text(&s.buffer), "world");

        let mut lsp = LspOverlayState::default();
        lsp.set_completions(vec![LspOverlayCompletion {
            label: "item".to_owned(),
            detail: None,
            insert_text: "item".to_owned(),
        }]);
        lsp.completion_cursor = 99;
        assert_eq!(
            lsp.accept_completion().map(|c| c.label),
            Some("item".to_owned())
        );

        let mut ctrl = IdeWorkbenchController::default();
        let group_id = ctrl.grid.active_group_id();
        for i in 0..MAX_OPEN_BUFFERS {
            let path = format!("f{i}.rs");
            ctrl.buffers
                .insert(path.clone(), IdeBufferSession::new(path, "x"));
        }
        assert!(
            ctrl.apply(IdeAction::OpenFile {
                group_id,
                path: "overflow.rs".to_owned(),
                title: "overflow.rs".to_owned(),
                content: "x".to_owned(),
                preview: false,
            })
            .is_err()
        );
    }

    #[test]
    fn protocol_panel_and_lsp_diag_projection() {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        state.apply_a2a_task(srx_proto::A2aTaskSummary {
            id: "t1".to_owned(),
            context_id: "c1".to_owned(),
            status: srx_proto::A2aTaskStatus::Submitted,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
            summary: "delegated".to_owned(),
        });
        state.apply_lsp_diag(srx_proto::LspDiagSummary {
            uri: "file:///main.rs".to_owned(),
            line: 3,
            character: 1,
            severity: 1,
            code: Some("E01".to_owned()),
            message: "bidi override".to_owned(),
        });

        let mut overlay = LspOverlayState::default();
        overlay.ingest_protocol_lsp_diag(&state.lsp_diags[0]);
        assert_eq!(overlay.diagnostics.len(), 1);
        assert_eq!(overlay.diagnostics[0].path, "file:///main.rs");

        let lines = format_protocol_panel_lines(&state);
        assert!(lines.iter().any(|l| l.contains("a2a=1 ag_ui=0 lsp=1")));
        assert!(lines.iter().any(|l| l.contains("UntrustedExternal")));

        let mut controller = IdeWorkbenchController::new();
        controller.apply_protocol_surface_snapshot(state);
        assert_eq!(controller.protocols.a2a_tasks.len(), 1);
        assert_eq!(controller.lsp_overlay.diagnostics.len(), 1);
        assert_eq!(
            controller.lsp_overlay.diagnostics[0].path,
            "file:///main.rs"
        );
    }
}
