//! Incremental thread Markdown renderer backed by `srx-kit::markdown` and `gpui::list`.
//!
//! Sealed assistant turns live in an immutable prefix (`sealed_blocks`); streaming deltas re-parse
//! only the `64 KiB`-bounded streaming tail inside [`srx_kit::markdown::IncrementalMarkdownDoc`].
//! Syntax highlighting is supplied through `crate::syntax::tokenize_line` so `tree-sitter` stays
//! strictly outside `srx-kit`, `srx-mobile`, and `srx-web`.

use crate::syntax::{SyntaxRole, tokenize_line};
use gpui::{
    AnyElement, Context, IntoElement, ListAlignment, ListState, ParentElement, Render,
    SharedString, Styled, Window, div, list, px,
};
use srx_kit::sanitize_presenter_text;
use std::ops::Range;

const MAX_MARKDOWN_CODE_LINES: usize = 256;
const MAX_MARKDOWN_TABLE_COLS: usize = 32;
const MAX_MARKDOWN_TABLE_ROWS: usize = 128;
const MAX_MARKDOWN_LIST_DEPTH: u8 = 8;
const MAX_MARKDOWN_INLINE_CHARS: usize = 1_024;
const MAX_MARKDOWN_BODY_CHARS: usize = 4_096;
const MAX_MARKDOWN_CELL_CHARS: usize = 128;

pub(crate) fn sanitize_markdown_inline(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_presenter_text(raw);
    if clean.chars().count() > max_chars {
        let prefix: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    } else {
        clean
    }
}

pub(crate) fn sanitize_markdown_multiline(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let joined = raw
        .lines()
        .map(sanitize_presenter_text)
        .collect::<Vec<_>>()
        .join("\n");
    if joined.chars().count() > max_chars {
        let prefix: String = joined.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    } else {
        joined
    }
}

pub(crate) fn format_markdown_table_row(cells: &[String]) -> String {
    cells
        .iter()
        .take(MAX_MARKDOWN_TABLE_COLS)
        .map(|c| sanitize_markdown_inline(c, MAX_MARKDOWN_CELL_CHARS))
        .collect::<Vec<_>>()
        .join(" | ")
}

pub(crate) fn format_tool_row_header(status: ToolRowStatus, title: &str, call_id: &str) -> String {
    let clean_title = sanitize_markdown_inline(title, MAX_MARKDOWN_INLINE_CHARS);
    let shown = if !clean_title.is_empty() {
        clean_title
    } else {
        let clean_id = sanitize_markdown_inline(call_id, 64);
        if clean_id.is_empty() {
            "Tool call".to_owned()
        } else {
            format!("Tool {clean_id}")
        }
    };
    format!("{} {shown}", tool_status_label(status))
}

pub use srx_kit::markdown::{
    MAX_MARKDOWN_TAIL_BYTES, ToolRowStatus, fence_lang_to_synthetic_path, tail_in_open_code_fence,
    tool_status_label,
};

/// Overdraw margin supplied to [`ListState::new`] for variable-height thread blocks.
const TIMELINE_LIST_OVERDRAW_PX: f32 = 200.0;

/// One syntax-highlighted line inside a fenced code block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightedCodeLine {
    pub text: String,
    pub spans: Vec<(Range<usize>, SyntaxRole)>,
}

/// Variable-height block item stored in [`IncrementalMarkdownDoc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkdownBlock {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph {
        text: String,
        links: Vec<String>,
    },
    CodeFence {
        lang: String,
        synthetic_path: &'static str,
        lines: Vec<HighlightedCodeLine>,
    },
    ListItem {
        depth: u8,
        ordered: bool,
        text: String,
    },
    BlockQuote {
        text: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    MathBlock {
        raw: String,
        rendered: String,
        nodes: Vec<srx_editor::MathNode>,
        blocked_reason: Option<String>,
    },
    ThinkingRow {
        id: u64,
        summary: String,
        body: String,
        expanded: bool,
    },
    ToolRow {
        id: u64,
        turn_id: String,
        call_id: String,
        title: String,
        output: String,
        cas_digest: Option<String>,
        total_bytes: u64,
        expanded: bool,
        status: ToolRowStatus,
    },
}

fn render_inline_latex_in_text(text: &str) -> String {
    let segments = srx_editor::split_inline_markdown_math(text);
    let mut out = String::with_capacity(text.len());
    for seg in segments {
        match seg {
            srx_editor::InlineMarkdownSegment::Text(plain) => out.push_str(&plain),
            srx_editor::InlineMarkdownSegment::InlineMath(m) => out.push_str(&m.unicode),
            srx_editor::InlineMarkdownSegment::BlockedMath(err) => {
                out.push_str(&format!("[blocked-math: {err}]"));
            }
        }
    }
    out
}

fn convert_block(block: &srx_kit::markdown::MarkdownBlock) -> MarkdownBlock {
    match block {
        srx_kit::markdown::MarkdownBlock::Heading { level, text } => MarkdownBlock::Heading {
            level: *level,
            text: render_inline_latex_in_text(text),
        },
        srx_kit::markdown::MarkdownBlock::Paragraph { text, links } => MarkdownBlock::Paragraph {
            text: render_inline_latex_in_text(text),
            links: links.clone(),
        },
        srx_kit::markdown::MarkdownBlock::CodeFence {
            lang,
            synthetic_path,
            lines,
        } => MarkdownBlock::CodeFence {
            lang: lang.clone(),
            synthetic_path,
            lines: lines
                .iter()
                .map(|ln| HighlightedCodeLine {
                    text: ln.text.clone(),
                    spans: ln
                        .spans
                        .iter()
                        .filter_map(|s| {
                            SyntaxRole::from_scope_id(s.role).map(|role| (s.range.clone(), role))
                        })
                        .collect(),
                })
                .collect(),
        },
        srx_kit::markdown::MarkdownBlock::ListItem {
            depth,
            ordered,
            text,
        } => MarkdownBlock::ListItem {
            depth: *depth,
            ordered: *ordered,
            text: render_inline_latex_in_text(text),
        },
        srx_kit::markdown::MarkdownBlock::BlockQuote { text } => MarkdownBlock::BlockQuote {
            text: render_inline_latex_in_text(text),
        },
        srx_kit::markdown::MarkdownBlock::Table { headers, rows } => MarkdownBlock::Table {
            headers: headers.clone(),
            rows: rows.clone(),
        },
        srx_kit::markdown::MarkdownBlock::MathBlock { tex } => {
            match srx_editor::parse_latex_math(tex) {
                Ok(parsed) => MarkdownBlock::MathBlock {
                    raw: parsed.source,
                    rendered: parsed.unicode,
                    nodes: parsed.nodes,
                    blocked_reason: None,
                },
                Err(err) => MarkdownBlock::MathBlock {
                    raw: String::new(),
                    rendered: format!("[blocked-math: {err}]"),
                    nodes: Vec::new(),
                    blocked_reason: Some(err.to_string()),
                },
            }
        }
        srx_kit::markdown::MarkdownBlock::ThinkingRow {
            id,
            summary,
            body,
            expanded,
        } => MarkdownBlock::ThinkingRow {
            id: *id,
            summary: summary.clone(),
            body: body.clone(),
            expanded: *expanded,
        },
        srx_kit::markdown::MarkdownBlock::ToolRow {
            id,
            turn_id,
            call_id,
            title,
            output,
            cas_digest,
            total_bytes,
            expanded,
            status,
        } => MarkdownBlock::ToolRow {
            id: *id,
            turn_id: turn_id.clone(),
            call_id: call_id.clone(),
            title: title.clone(),
            output: output.clone(),
            cas_digest: cas_digest.clone(),
            total_bytes: *total_bytes,
            expanded: *expanded,
            status: *status,
        },
    }
}

/// Incremental document delegating parsing, link checks, BiDi scrubbing, and `64 KiB` tail caps
/// to [`srx_kit::markdown::IncrementalMarkdownDoc`].
#[derive(Debug, Clone)]
pub struct IncrementalMarkdownDoc {
    inner: srx_kit::markdown::IncrementalMarkdownDoc,
    sealed_view: Vec<MarkdownBlock>,
    tail_view: Vec<MarkdownBlock>,
}

impl IncrementalMarkdownDoc {
    /// Creates an empty incremental document scoped to `worktree_root` for link validation.
    #[must_use]
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            inner: srx_kit::markdown::IncrementalMarkdownDoc::new(worktree_root),
            sealed_view: Vec::new(),
            tail_view: Vec::new(),
        }
    }

    fn sync_views(&mut self) {
        self.sealed_view = self
            .inner
            .sealed_blocks()
            .iter()
            .map(convert_block)
            .collect();
        self.tail_view = self.inner.tail_blocks().iter().map(convert_block).collect();
    }

    /// Appends a streaming Markdown delta and re-parses only the unsealed tail via `srx-kit`.
    pub fn push_delta(&mut self, delta: &str) {
        let mut hl = |path: &str, line: &str| {
            tokenize_line(path, line)
                .into_iter()
                .map(|(range, role)| srx_kit::markdown::SyntaxSpan {
                    range,
                    role: role.to_scope_id(),
                })
                .collect()
        };
        self.inner.push_delta_with_highlighter(delta, &mut hl);
        self.sync_views();
    }

    /// Seals the current streaming tail into immutable `sealed_blocks`.
    pub fn seal_turn(&mut self) {
        self.inner.seal_turn();
        self.sync_views();
    }

    /// Clears all sealed and unsealed blocks from the timeline.
    pub fn clear(&mut self) {
        self.inner.clear();
        self.sealed_view.clear();
        self.tail_view.clear();
    }

    /// Returns `true` when unsealed streaming Markdown text is buffered.
    #[must_use]
    pub fn has_streaming_tail(&self) -> bool {
        self.inner.has_streaming_tail()
    }

    /// Appends a collapsible thinking row to the sealed timeline and returns its id.
    pub fn push_thinking(&mut self, summary: impl Into<String>, body: impl Into<String>) -> u64 {
        let id = self.inner.push_thinking(summary, body);
        self.sync_views();
        id
    }

    /// Appends a collapsible tool-output row to the sealed timeline and returns its id.
    pub fn push_tool_output(&mut self, title: impl Into<String>, output: impl Into<String>) -> u64 {
        let id = self.inner.push_tool_output(title, output);
        self.sync_views();
        id
    }

    /// Appends a collapsible tool-output row with optional CAS spill metadata.
    pub fn push_tool_output_with_cas(
        &mut self,
        title: impl Into<String>,
        output: impl Into<String>,
        cas_digest: Option<String>,
        total_bytes: u64,
    ) -> u64 {
        let id = self
            .inner
            .push_tool_output_with_cas(title, output, cas_digest, total_bytes);
        self.sync_views();
        id
    }

    /// Starts, or re-uses, a running tool row keyed by (`turn_id`, `call_id`) and titled `title`.
    pub fn upsert_tool_start(
        &mut self,
        turn_id: impl Into<String>,
        call_id: impl Into<String>,
        title: impl Into<String>,
    ) -> u64 {
        let id = self.inner.upsert_tool_start(turn_id, call_id, title);
        self.sync_views();
        id
    }

    /// Fills the output of the turn's tool row for `call_id`, creating one when the start was missed.
    pub fn set_tool_output_for_call(
        &mut self,
        turn_id: impl Into<String>,
        call_id: impl Into<String>,
        output: impl Into<String>,
        cas_digest: Option<String>,
        total_bytes: u64,
    ) -> u64 {
        let id =
            self.inner
                .set_tool_output_for_call(turn_id, call_id, output, cas_digest, total_bytes);
        self.sync_views();
        id
    }

    /// Marks the turn's tool row for `call_id` finished, ok or failed. Returns `true` on a match.
    pub fn finish_tool_call(&mut self, turn_id: &str, call_id: &str, ok: bool) -> bool {
        let changed = self.inner.finish_tool_call(turn_id, call_id, ok);
        if changed {
            self.sync_views();
        }
        changed
    }

    /// Closes a completed turn's still-running tool rows. Returns the count that changed.
    pub fn finalize_completed_turn(&mut self, turn_id: &str) -> usize {
        let changed = self.inner.finalize_completed_turn(turn_id);
        if changed > 0 {
            self.sync_views();
        }
        changed
    }

    /// Marks a turn's still-running tool rows stopped, for a cancelled or failed turn.
    pub fn stop_turn_tool_rows(&mut self, turn_id: &str) -> usize {
        let stopped = self.inner.stop_turn_tool_rows(turn_id);
        if stopped > 0 {
            self.sync_views();
        }
        stopped
    }

    /// Toggles the expanded state of a thinking or tool row by `id`.
    pub fn toggle_row(&mut self, id: u64) -> bool {
        let changed = self.inner.toggle_row(id);
        if changed {
            self.sync_views();
        }
        changed
    }

    /// Returns the total block count across sealed and streaming sections.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.sealed_view.len().saturating_add(self.tail_view.len())
    }

    /// Returns the number of immutable sealed blocks.
    #[must_use]
    pub fn sealed_len(&self) -> usize {
        self.sealed_view.len()
    }

    /// Returns the block at flat index `idx`.
    #[must_use]
    pub fn block_at(&self, idx: usize) -> Option<&MarkdownBlock> {
        if let Some(b) = self.sealed_view.get(idx) {
            return Some(b);
        }
        self.tail_view
            .get(idx.saturating_sub(self.sealed_view.len()))
    }
}

fn render_block_element(block: &MarkdownBlock) -> AnyElement {
    match block {
        MarkdownBlock::Heading { text, .. } => div()
            .text_base()
            .py(px(4.0))
            .child(SharedString::from(sanitize_markdown_inline(
                text,
                MAX_MARKDOWN_INLINE_CHARS,
            )))
            .into_any_element(),
        MarkdownBlock::Paragraph { text, .. } => div()
            .text_sm()
            .py(px(2.0))
            .child(SharedString::from(sanitize_markdown_multiline(
                text,
                MAX_MARKDOWN_BODY_CHARS,
            )))
            .into_any_element(),
        MarkdownBlock::CodeFence { lines, .. } => {
            let mut col = div()
                .flex()
                .flex_col()
                .py(px(4.0))
                .px(px(8.0))
                .rounded(px(6.0));
            for line in lines.iter().take(MAX_MARKDOWN_CODE_LINES) {
                col = col.child(div().text_xs().child(SharedString::from(
                    sanitize_markdown_inline(&line.text, MAX_MARKDOWN_INLINE_CHARS),
                )));
            }
            col.into_any_element()
        }
        MarkdownBlock::ListItem { depth, text, .. } => div()
            .pl(px(
                f32::from((*depth).min(MAX_MARKDOWN_LIST_DEPTH)) * 14.0 + 10.0
            ))
            .text_sm()
            .child(SharedString::from(format!(
                "• {}",
                sanitize_markdown_multiline(text, MAX_MARKDOWN_BODY_CHARS)
            )))
            .into_any_element(),
        MarkdownBlock::BlockQuote { text } => div()
            .pl(px(10.0))
            .text_sm()
            .child(SharedString::from(sanitize_markdown_multiline(
                text,
                MAX_MARKDOWN_BODY_CHARS,
            )))
            .into_any_element(),
        MarkdownBlock::Table { headers, rows } => {
            let mut col = div().flex().flex_col().py(px(4.0));
            col = col.child(
                div()
                    .text_xs()
                    .child(SharedString::from(format_markdown_table_row(headers))),
            );
            for row in rows.iter().take(MAX_MARKDOWN_TABLE_ROWS) {
                col = col.child(
                    div()
                        .text_xs()
                        .child(SharedString::from(format_markdown_table_row(row))),
                );
            }
            col.into_any_element()
        }
        MarkdownBlock::MathBlock { rendered, .. } => div()
            .text_sm()
            .py(px(4.0))
            .px(px(8.0))
            .rounded(px(6.0))
            .child(SharedString::from(sanitize_markdown_multiline(
                rendered,
                MAX_MARKDOWN_BODY_CHARS,
            )))
            .into_any_element(),
        MarkdownBlock::ThinkingRow {
            summary,
            body,
            expanded,
            ..
        } => {
            let mut col = div().flex().flex_col().py(px(2.0));
            col = col.child(
                div()
                    .text_xs()
                    .child(SharedString::from(sanitize_markdown_inline(
                        summary,
                        MAX_MARKDOWN_INLINE_CHARS,
                    ))),
            );
            if *expanded {
                col = col.child(div().text_xs().child(SharedString::from(
                    sanitize_markdown_multiline(body, MAX_MARKDOWN_BODY_CHARS),
                )));
            }
            col.into_any_element()
        }
        MarkdownBlock::ToolRow {
            call_id,
            title,
            output,
            expanded,
            status,
            ..
        } => {
            let mut col = div().flex().flex_col().py(px(2.0));
            col = col.child(
                div()
                    .text_xs()
                    .child(SharedString::from(format_tool_row_header(
                        *status, title, call_id,
                    ))),
            );
            if *expanded {
                col = col.child(div().text_xs().child(SharedString::from(
                    sanitize_markdown_multiline(output, MAX_MARKDOWN_BODY_CHARS),
                )));
            }
            col.into_any_element()
        }
    }
}

/// GPUI entity presenting [`IncrementalMarkdownDoc`] via variable-height [`gpui::list`].
pub struct TimelineView {
    pub doc: IncrementalMarkdownDoc,
    pub list_state: ListState,
    last_rendered_len: usize,
}

impl TimelineView {
    /// Creates a bottom-aligned timeline view with zero initial items.
    #[must_use]
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            doc: IncrementalMarkdownDoc::new(worktree_root),
            list_state: ListState::new(0, ListAlignment::Bottom, px(TIMELINE_LIST_OVERDRAW_PX)),
            last_rendered_len: 0,
        }
    }

    /// Reconciles `list_state` item count after appending or updating blocks.
    pub fn sync_list_state(&mut self) {
        let next_len = self.doc.block_count();
        if next_len != self.last_rendered_len {
            self.list_state.reset(next_len);
            self.last_rendered_len = next_len;
        }
    }
}

impl Render for TimelineView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<'_, Self>) -> impl IntoElement {
        self.sync_list_state();
        let blocks: Vec<MarkdownBlock> = (0..self.doc.block_count())
            .filter_map(|i| self.doc.block_at(i).cloned())
            .collect();
        list(self.list_state.clone(), move |idx, _window, _cx| {
            blocks
                .get(idx)
                .map(render_block_element)
                .unwrap_or_else(|| div().into_any_element())
        })
        .size_full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_lang_covers_all_syntax_extensions() {
        let cases = [
            ("rs", "snippet.rs"),
            ("rust", "snippet.rs"),
            ("sn", "snippet.sn"),
            ("toml", "snippet.toml"),
            ("yaml", "snippet.yaml"),
            ("yml", "snippet.yaml"),
            ("json", "snippet.json"),
            ("jsonl", "snippet.jsonl"),
            ("md", "snippet.md"),
            ("cedar", "snippet.cedar"),
            ("sh", "snippet.sh"),
            ("bash", "snippet.sh"),
            ("zsh", "snippet.sh"),
            ("ts", "snippet.ts"),
            ("tsx", "snippet.tsx"),
            ("js", "snippet.js"),
            ("jsx", "snippet.jsx"),
            ("py", "snippet.py"),
            ("swift", "snippet.swift"),
            ("kt", "snippet.kt"),
            ("go", "snippet.go"),
            ("unknown", "snippet.txt"),
        ];
        for (lang, expected) in cases {
            assert_eq!(fence_lang_to_synthetic_path(lang), expected);
        }
    }

    #[test]
    fn incremental_markdown_seals_prefix_filters_links_and_highlights_code() {
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        doc.push_delta(
            "# Title\n\nSafe [ok](https://example.com) and [bad](javascript:alert(1))\n\n",
        );
        doc.push_delta("```rust\nfn main() {}\n```\n");
        assert!(doc.block_count() >= 3);
        assert_eq!(doc.sealed_len(), 0);

        if let Some(MarkdownBlock::Paragraph { links, .. }) = doc.block_at(1) {
            assert_eq!(links, &vec!["https://example.com".to_owned()]);
        } else {
            panic!("expected paragraph block at index 1");
        }
        if let Some(MarkdownBlock::CodeFence {
            synthetic_path,
            lines,
            ..
        }) = doc.block_at(2)
        {
            assert_eq!(*synthetic_path, "snippet.rs");
            assert_eq!(lines.len(), 1);
            assert!(!lines[0].spans.is_empty());
        } else {
            panic!("expected code fence block at index 2");
        }

        doc.seal_turn();
        assert_eq!(doc.sealed_len(), doc.block_count());
        let think_id = doc.push_thinking("Thought", "details\u{202E}");
        let tool_id = doc.push_tool_output("cargo test", "ok");
        assert!(doc.toggle_row(think_id));
        assert!(doc.toggle_row(tool_id));
        assert!(!doc.toggle_row(9999));

        doc.push_delta("Next\u{202E} turn");
        assert!(doc.block_count() > doc.sealed_len());
        if let Some(MarkdownBlock::Paragraph { text, .. }) = doc.block_at(doc.block_count() - 1) {
            assert_eq!(text, "Next turn");
        } else {
            panic!("expected streaming paragraph");
        }
    }

    #[test]
    fn open_code_fence_detector_tracks_backtick_and_tilde() {
        assert!(!tail_in_open_code_fence("I will look at the file."));
        assert!(!tail_in_open_code_fence("```rust\nlet x = 1;\n```"));
        assert!(tail_in_open_code_fence("Here:\n```rust\nlet x = 1;"));
        assert!(tail_in_open_code_fence("~~~\ncode"));
        assert!(!tail_in_open_code_fence("~~~\ncode\n~~~"));
        assert!(tail_in_open_code_fence("````\ncode\n```"));
        assert!(!tail_in_open_code_fence("```\ncode\n````"));
        assert!(!tail_in_open_code_fence("use `cargo` now"));
    }

    #[test]
    fn row_seals_open_text_but_keeps_open_fence_whole() {
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        doc.push_delta("I will look at the file.");
        let _ = doc.upsert_tool_start("t-1", "c-1", "read_file");
        assert_eq!(doc.sealed_len(), 2);
        assert!(matches!(
            doc.block_at(0),
            Some(MarkdownBlock::Paragraph { .. })
        ));
        assert!(matches!(
            doc.block_at(1),
            Some(MarkdownBlock::ToolRow { .. })
        ));
        assert!(!doc.has_streaming_tail());

        let mut doc2 = IncrementalMarkdownDoc::new("/tmp/repo");
        doc2.push_delta("Here:\n```rust\nlet x = 1;");
        let _ = doc2.upsert_tool_start("t-1", "c-1", "read_file");
        assert!(doc2.has_streaming_tail());
        doc2.push_delta("\nlet y = 2;\n```\n");
        doc2.seal_turn();
        let fences = (0..doc2.block_count())
            .filter(|&i| matches!(doc2.block_at(i), Some(MarkdownBlock::CodeFence { .. })))
            .count();
        assert_eq!(fences, 1, "open fence must not split into two halves");
    }

    #[test]
    fn pulldown_cmark_math_events_render_and_block_unsafe_tex() {
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        doc.push_delta("Energy $E = mc^2$.\n\n$$\\frac{1}{2} + \\alpha$$\n\n$$\\write18{id}$$\n");
        let para_text = match doc.block_at(0) {
            Some(MarkdownBlock::Paragraph { text, .. }) => text.as_str(),
            other => panic!("expected Paragraph at 0, got {other:?}"),
        };
        assert!(
            para_text.contains("E = mc²"),
            "expected inline Unicode math in paragraph: {para_text}"
        );
        let math_blocks: Vec<(&str, &Option<String>)> = (0..doc.block_count())
            .filter_map(|i| match doc.block_at(i) {
                Some(MarkdownBlock::MathBlock {
                    rendered,
                    blocked_reason,
                    ..
                }) => Some((rendered.as_str(), blocked_reason)),
                _ => None,
            })
            .collect();
        assert_eq!(math_blocks.len(), 2, "expected two MathBlock entries");
        assert!(math_blocks[0].1.is_none());
        assert!(math_blocks[0].0.contains("1/2"));
        assert!(math_blocks[0].0.contains('α'));
        assert!(math_blocks[1].1.is_some());
        assert!(math_blocks[1].0.contains("[blocked-math:"));
    }

    #[test]
    fn markdown_block_presenter_sanitizes_and_bounds_hostile_blocks() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        assert_eq!(sanitize_markdown_inline(dirty, 0), "");
        assert_eq!(sanitize_markdown_inline(dirty, 5), "Redt…");
        assert_eq!(
            sanitize_markdown_multiline(&format!("{dirty}line2\x1b[32m!\x1b[0m"), 64),
            "Redtxt\nline2!"
        );

        let wide_cells: Vec<String> = (0..(MAX_MARKDOWN_TABLE_COLS + 8))
            .map(|i| format!("\x1b[31mc{i}\u{202E}"))
            .collect();
        let row_str = format_markdown_table_row(&wide_cells);
        assert!(!row_str.contains('\x1b'));
        assert!(!row_str.contains('\u{202E}'));
        assert_eq!(row_str.split(" | ").count(), MAX_MARKDOWN_TABLE_COLS);

        let label = tool_status_label(ToolRowStatus::Running);
        assert_eq!(
            format_tool_row_header(ToolRowStatus::Running, dirty, "raw"),
            format!("{label} Redtxt")
        );
        assert_eq!(
            format_tool_row_header(ToolRowStatus::Running, "\x1b[0m\u{202E}", dirty),
            format!("{label} Tool Redtxt")
        );
        assert_eq!(
            format_tool_row_header(ToolRowStatus::Running, "", "\x1b[0m\u{202E}"),
            format!("{label} Tool call")
        );

        let code_lines: Vec<HighlightedCodeLine> = (0..(MAX_MARKDOWN_CODE_LINES + 10))
            .map(|_| HighlightedCodeLine {
                text: dirty.to_owned(),
                spans: Vec::new(),
            })
            .collect();
        let blocks = [
            MarkdownBlock::Heading {
                level: 1,
                text: dirty.to_owned(),
            },
            MarkdownBlock::Paragraph {
                text: dirty.to_owned(),
                links: Vec::new(),
            },
            MarkdownBlock::CodeFence {
                lang: "rs".to_owned(),
                synthetic_path: "snippet.rs",
                lines: code_lines,
            },
            MarkdownBlock::ListItem {
                depth: u8::MAX,
                ordered: false,
                text: dirty.to_owned(),
            },
            MarkdownBlock::BlockQuote {
                text: dirty.to_owned(),
            },
            MarkdownBlock::Table {
                headers: wide_cells.clone(),
                rows: vec![wide_cells; MAX_MARKDOWN_TABLE_ROWS + 4],
            },
            MarkdownBlock::MathBlock {
                raw: dirty.to_owned(),
                rendered: dirty.to_owned(),
                nodes: Vec::new(),
                blocked_reason: None,
            },
            MarkdownBlock::ThinkingRow {
                id: 1,
                summary: dirty.to_owned(),
                body: dirty.to_owned(),
                expanded: true,
            },
            MarkdownBlock::ToolRow {
                id: 2,
                turn_id: "t1".to_owned(),
                call_id: dirty.to_owned(),
                title: String::new(),
                output: dirty.to_owned(),
                cas_digest: None,
                total_bytes: 10,
                expanded: true,
                status: ToolRowStatus::Ok,
            },
        ];
        for block in &blocks {
            let _ = render_block_element(block);
        }
    }
}
