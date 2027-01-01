//! Canonical `wasm32`-clean dual-grammar Logseq Outliner Core parser and lossless edit engine.
//!
//! Used by both `srx-editor` (Desktop/TUI/Web Live-Preview) and `srx-index`
//! (`default-features = false`, zero C `tree-sitter` dependency).
//! Keeps non-bullet repository Markdown (`README.md`, `design/*.md`, `plan/**`) untouched.

use crate::buffer::TextEdit;
use serde::{Deserialize, Serialize};
use srx_proto::ByteOffset;
use std::ops::Range;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Maximum document byte size parsed into the structured `BlockTree` (`600 KiB`).
pub const MAX_OUTLINER_BYTES: usize = 600 * 1024;

/// Maximum transitive `((block-uuid))` transclusion recursion depth.
pub const MAX_TRANSCLUSION_DEPTH: u8 = 4;

/// Errors returned by slug validation and outliner helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OutlinerError {
    #[error("page slug must not be empty")]
    EmptySlug,
    #[error("page slug contains invalid path traversal or separator characters")]
    InvalidSlugPath,
    #[error("page slug contains control or invisible characters")]
    InvalidSlugChars,
    #[error("page slug matches a Windows reserved device name: {0}")]
    ReservedDeviceName(String),
}

/// Document grammar mode for dual-grammar lossless parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum DocumentGrammar {
    /// Indented bullet tree inside a marked File Graph (`pages/`, `journals/`).
    BulletOutliner = 0,
    /// Standard prose Markdown kept intact without bullet rewriting or `id::` injection.
    ProseSections = 1,
    /// Org-mode outline inside a marked File Graph (`.org`; passive `#+BEGIN_SRC`, zero Babel exec).
    OrgOutliner = 2,
}

/// Task status markers recognized at the start of a block body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskMarker {
    Todo,
    Doing,
    Done,
    Later,
    Now,
    Waiting,
    Cancelled,
}

impl TaskMarker {
    /// Returns the uppercase keyword stored in Markdown.
    pub const fn as_keyword(self) -> &'static str {
        match self {
            Self::Todo => "TODO",
            Self::Doing => "DOING",
            Self::Done => "DONE",
            Self::Later => "LATER",
            Self::Now => "NOW",
            Self::Waiting => "WAITING",
            Self::Cancelled => "CANCELLED",
        }
    }

    /// Returns the next task state in the standard click cycle.
    pub const fn next_cycle(self) -> Self {
        match self {
            Self::Todo => Self::Doing,
            Self::Doing => Self::Done,
            Self::Done => Self::Todo,
            Self::Later => Self::Now,
            Self::Now => Self::Done,
            Self::Waiting => Self::Doing,
            Self::Cancelled => Self::Todo,
        }
    }

    /// Parses a leading task keyword followed by whitespace or end-of-line.
    pub fn parse_leading(text: &str) -> Option<(Self, usize)> {
        let candidates = [
            ("CANCELLED", Self::Cancelled),
            ("CANCELED", Self::Cancelled),
            ("WAITING", Self::Waiting),
            ("DOING", Self::Doing),
            ("LATER", Self::Later),
            ("TODO", Self::Todo),
            ("DONE", Self::Done),
            ("NOW", Self::Now),
        ];
        for (kw, marker) in candidates {
            if let Some(rest) = text.strip_prefix(kw)
                && (rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t'))
            {
                return Some((marker, kw.len()));
            }
        }
        None
    }
}

/// Inferred type for a `key:: value` block property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PropertyType {
    Text,
    Number,
    Date,
    Bool,
    Url,
    Ref,
}

/// Parsed `key:: value` property attached to a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProperty {
    pub key: String,
    pub value: String,
    pub prop_type: PropertyType,
}

/// Link target extracted from a block for indexing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutlinerLinkKind {
    Page,
    Tag,
    Alias,
    Block,
    Plan,
}

/// Directed link edge emitted by parsing a block.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutlinerLink {
    pub kind: OutlinerLinkKind,
    pub target: String,
}

/// Styled inline span produced for Live-Preview rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InlineSpan {
    Text(String),
    Bold(String),
    Italic(String),
    Code(String),
    Highlight(String),
    Strike(String),
    Cloze(String),
    Query(String),
    WikiLink(String),
    Tag(String),
    BlockRef(String),
    EmbedCode(String),
    EmbedThread(String),
    EmbedTerminal(String),
    EmbedPage(String),
    EmbedBlock(String),
    Math(String),
    DisplayMath(String),
    Video(String),
    Renderer(String),
    Macro { name: String, args: Vec<String> },
    Image { alt: String, path: String },
    Url(String),
    ExternalLink { label: String, url: String },
}

/// Single parsed block inside a [`BlockTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlinerBlock {
    /// Full byte span including indentation and bullet marker.
    pub byte_range: Range<ByteOffset>,
    /// Editable body byte span excluding leading indentation and bullet marker.
    pub content_range: Range<ByteOffset>,
    pub line_start: usize,
    pub line_end: usize,
    pub depth: u16,
    pub parent: Option<usize>,
    pub explicit_uuid: Option<String>,
    pub task_state: Option<TaskMarker>,
    /// `1` = `[#A]`, `2` = `[#B]`, `3` = `[#C]`.
    pub priority: Option<u8>,
    pub scheduled_ns: Option<i64>,
    pub deadline_ns: Option<i64>,
    pub properties: Vec<BlockProperty>,
    pub links: Vec<OutlinerLink>,
    pub spans: Vec<InlineSpan>,
}

impl OutlinerBlock {
    /// Returns the effective due timestamp (`deadline_ns` takes precedence over `scheduled_ns`).
    pub const fn due_ns(&self) -> Option<i64> {
        match self.deadline_ns {
            Some(ns) => Some(ns),
            None => self.scheduled_ns,
        }
    }
}

/// Parsed dual-grammar document representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTree {
    pub grammar: DocumentGrammar,
    /// `true` when input exceeded [`MAX_OUTLINER_BYTES`] and skipped structured parsing.
    pub raw_fallback: bool,
    pub page_properties: Vec<BlockProperty>,
    pub blocks: Vec<OutlinerBlock>,
}

/// Live-Preview display view for one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockPreview<'a> {
    Raw(&'a str),
    Rendered(&'a [InlineSpan]),
}

/// Returns `true` when `rel_path` sits under `pages/` or `journals/`.
fn is_vault_note_path(rel_path: &str) -> bool {
    let trimmed = rel_path.trim().replace('\\', "/");
    let stripped = trimmed
        .strip_prefix("./")
        .or_else(|| trimmed.strip_prefix('/'))
        .unwrap_or(&trimmed);
    let lower = stripped.to_ascii_lowercase();
    lower.starts_with("pages/") || lower.starts_with("journals/")
}

/// Detects `BulletOutliner` vs. `ProseSections` strictly without false positives.
///
/// Bare `pages/` directories outside a marked vault (e.g., Next.js/Nuxt/Astro repos)
/// always classify as `ProseSections`.
pub fn detect_document_grammar(
    rel_path: &str,
    in_marked_vault: bool,
    text: &str,
) -> DocumentGrammar {
    if !in_marked_vault {
        return DocumentGrammar::ProseSections;
    }
    let normalized = rel_path.trim().replace('\\', "/");
    let stripped = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
        .unwrap_or(&normalized);
    let lower = stripped.to_ascii_lowercase();
    if lower.starts_with("plan/")
        || text.contains("<!-- srx:sync:start:")
        || text.contains("<!-- srx:plan:meta")
    {
        return DocumentGrammar::ProseSections;
    }
    if lower.ends_with(".org") {
        return DocumentGrammar::OrgOutliner;
    }
    if !is_vault_note_path(stripped) {
        return DocumentGrammar::ProseSections;
    }

    let mut in_fence = false;
    let mut saw_body = false;
    let mut saw_bullet = false;
    let mut in_front_matter = true;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            saw_body = true;
            in_front_matter = false;
            continue;
        }
        if in_fence {
            continue;
        }
        if parse_property_line(trimmed).is_some() {
            continue;
        }
        in_front_matter = false;
        saw_body = true;
        if trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
            || trimmed == "-"
            || trimmed == "*"
        {
            saw_bullet = true;
            continue;
        }
        if saw_bullet && (line.starts_with(' ') || line.starts_with('\t')) {
            continue;
        }
        return DocumentGrammar::ProseSections;
    }
    let _ = (saw_body, in_front_matter);
    DocumentGrammar::BulletOutliner
}

/// Validates and normalizes a Logseq page slug safely across macOS, Linux, and Windows.
///
/// Supports Logseq namespaces (`Project/Design` and `Project___Design` both normalize to
/// `project/design`) while strictly rejecting traversal (`..`), absolute paths, backslashes,
/// empty segments, invisible/BiDi chars, and Windows reserved device names on every segment.
pub fn normalize_page_slug(raw: &str) -> Result<String, OutlinerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OutlinerError::EmptySlug);
    }
    if trimmed.chars().any(srx_proto::is_invisible_or_control) {
        return Err(OutlinerError::InvalidSlugChars);
    }
    if trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("//")
    {
        return Err(OutlinerError::InvalidSlugPath);
    }
    let normalized_ns = trimmed.replace("___", "/");
    let mut segments = Vec::new();
    for raw_seg in normalized_ns.split('/') {
        let seg = raw_seg.trim();
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains("..") {
            return Err(OutlinerError::InvalidSlugPath);
        }
        let stem = seg.split('.').next().unwrap_or(seg);
        let upper = stem.to_ascii_uppercase();
        let is_reserved = matches!(
            upper.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if is_reserved {
            return Err(OutlinerError::ReservedDeviceName(upper));
        }
        // Normalize to NFC so a combining-mark title (NFD, typed on macOS) and its precomposed
        // form (NFC) map to one slug, per `design/outliner.md`.
        let lowered = seg.to_lowercase();
        segments.push(lowered.nfc().collect::<String>());
    }
    Ok(segments.join("/"))
}

/// Returns `true` only for safe `http://` and `https://` property URLs.
pub fn is_safe_property_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("https://") && trimmed.len() > "https://".len())
        || (lower.starts_with("http://") && trimmed.len() > "http://".len())
}

/// Parses a single `key:: value` property line if valid.
fn parse_property_line(trimmed: &str) -> Option<BlockProperty> {
    let (key_raw, val_raw) = trimmed.split_once("::")?;
    let key = key_raw.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    let value = val_raw.trim();
    let prop_type = infer_property_type(value);
    Some(BlockProperty {
        key: key.to_ascii_lowercase(),
        value: value.to_owned(),
        prop_type,
    })
}

fn infer_property_type(value: &str) -> PropertyType {
    if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") {
        return PropertyType::Bool;
    }
    if is_iso_date(value) {
        return PropertyType::Date;
    }
    if value.starts_with("[[") && value.ends_with("]]") {
        return PropertyType::Ref;
    }
    if is_safe_property_url(value) {
        return PropertyType::Url;
    }
    if !value.is_empty() && value.parse::<f64>().is_ok() {
        return PropertyType::Number;
    }
    PropertyType::Text
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn parse_priority(text: &str) -> Option<u8> {
    if text.starts_with("[#A]") {
        Some(1)
    } else if text.starts_with("[#B]") {
        Some(2)
    } else if text.starts_with("[#C]") {
        Some(3)
    } else {
        None
    }
}

fn leading_indent_cols(line: &str) -> (usize, u16) {
    let mut byte_idx = 0usize;
    let mut cols = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => {
                byte_idx += 1;
                cols += 1;
            }
            '\t' => {
                byte_idx += 1;
                cols += 2;
            }
            _ => break,
        }
    }
    (byte_idx, (cols / 2) as u16)
}

fn ymd_to_epoch_ns(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days.checked_mul(86_400_i64 * 1_000_000_000_i64)
}

fn parse_planning_timestamp(line: &str, keyword: &str) -> Option<i64> {
    let idx = line.find(keyword)?;
    let after = line[idx + keyword.len()..].trim_start();
    let date_part = after.strip_prefix('<')?;
    if date_part.len() < 10 {
        return None;
    }
    let b = date_part.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = date_part[0..4].parse().ok()?;
    let month: u32 = date_part[5..7].parse().ok()?;
    let day: u32 = date_part[8..10].parse().ok()?;
    let base_ns = ymd_to_epoch_ns(year, month, day)?;
    let close = date_part.find('>')?;
    let tail = &date_part[10..close];
    for tok in tail.split_whitespace() {
        let tb = tok.as_bytes();
        if tb.len() == 5
            && tb[2] == b':'
            && tb[0..2].iter().all(u8::is_ascii_digit)
            && tb[3..5].iter().all(u8::is_ascii_digit)
            && let (Ok(hh), Ok(mm)) = (tok[0..2].parse::<i64>(), tok[3..5].parse::<i64>())
            && hh < 24
            && mm < 60
        {
            return base_ns.checked_add((hh * 3600 + mm * 60) * 1_000_000_000);
        }
    }
    Some(base_ns)
}

fn has_odd_leading_backslashes(bytes: &[u8], pos: usize) -> bool {
    let mut count = 0usize;
    let mut k = pos;
    while k > 0 && bytes[k - 1] == b'\\' {
        count += 1;
        k -= 1;
    }
    count % 2 == 1
}

fn find_unescaped_double_dollar(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut search = from;
    while let Some(rel) = text[search..].find("$$") {
        let abs = search + rel;
        if !has_odd_leading_backslashes(bytes, abs) {
            return Some(abs - from);
        }
        search = abs + 2;
    }
    None
}

fn parse_inline_and_links(text: &str) -> (Vec<InlineSpan>, Vec<OutlinerLink>) {
    let mut spans = Vec::new();
    let mut links = Vec::new();
    let mut plain = String::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    let flush_plain = |plain: &mut String, spans: &mut Vec<InlineSpan>| {
        if !plain.is_empty() {
            spans.push(InlineSpan::Text(std::mem::take(plain)));
        }
    };

    while i < bytes.len() {
        // Inline code MUST precede links, tags, embeds, math, and block refs so `` `[[x]]` `` is literal.
        if bytes[i] == b'`'
            && let Some(rel_end) = text[i + 1..].find('`')
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Code(text[i + 1..i + 1 + rel_end].to_owned()));
            i += 1 + rel_end + 1;
            continue;
        }
        // Display LaTeX math: $$...$$
        if text[i..].starts_with("$$")
            && !has_odd_leading_backslashes(bytes, i)
            && let Some(rel_end) = find_unescaped_double_dollar(text, i + 2)
        {
            let inner = text[i + 2..i + 2 + rel_end].trim();
            if rel_end > 0 && !inner.is_empty() {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::DisplayMath(inner.to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
        }
        // Inline LaTeX math: $...$ (guards currency literals like $100, $10-$20, $5 + $6).
        if bytes[i] == b'$'
            && (i == 0 || bytes[i - 1] != b'$')
            && !has_odd_leading_backslashes(bytes, i)
            && i + 1 < bytes.len()
            && !bytes[i + 1].is_ascii_whitespace()
            && bytes[i + 1] != b'$'
        {
            let rest = &text[i + 1..];
            let rbytes = rest.as_bytes();
            let mut close_pos = None;
            let mut j = 0usize;
            while j < rbytes.len() {
                let b = rbytes[j];
                if b == b'\n' || b == b'\r' {
                    break;
                }
                if b == b'$' && !has_odd_leading_backslashes(rbytes, j) {
                    close_pos = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(rel_end) = close_pos
                && rel_end > 0
                && !rbytes[rel_end - 1].is_ascii_whitespace()
                && !rbytes
                    .get(rel_end + 1)
                    .is_some_and(u8::is_ascii_alphanumeric)
            {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Math(rest[..rel_end].to_owned()));
                i += 1 + rel_end + 1;
                continue;
            }
        }
        // Markdown alias link pointing at a Logseq page: [label]([[Page]])
        if bytes[i] == b'['
            && !text[i..].starts_with("[[")
            && let Some(mid) = text[i + 1..].find("]([[")
            && let Some(end_rel) = text[i + 1 + mid + 4..].find("]])")
        {
            let target = &text[i + 1 + mid + 4..i + 1 + mid + 4 + end_rel];
            if !target.is_empty() {
                flush_plain(&mut plain, &mut spans);
                let kind = if target.to_ascii_lowercase().starts_with("plan/") {
                    OutlinerLinkKind::Plan
                } else {
                    OutlinerLinkKind::Page
                };
                links.push(OutlinerLink {
                    kind,
                    target: target.to_owned(),
                });
                spans.push(InlineSpan::WikiLink(target.to_owned()));
                i = i + 1 + mid + 4 + end_rel + 3;
                continue;
            }
        }
        // Markdown vault raster image embed: ![alt](../assets/img.png) or ![alt](assets/img.png)
        if text[i..].starts_with("![")
            && let Some(mid) = text[i + 2..].find("](")
        {
            let alt = &text[i + 2..i + 2 + mid];
            if !alt.contains(']')
                && !alt.contains('\n')
                && alt.len() <= 256
                && let Some(end_rel) = text[i + 2 + mid + 2..].find(')')
            {
                let raw_path = text[i + 2 + mid + 2..i + 2 + mid + 2 + end_rel].trim();
                if let Some(norm_path) = normalize_vault_asset_rel_path(raw_path) {
                    flush_plain(&mut plain, &mut spans);
                    spans.push(InlineSpan::Image {
                        alt: alt.to_owned(),
                        path: norm_path,
                    });
                    i = i + 2 + mid + 2 + end_rel + 1;
                    continue;
                }
            }
        }
        // Markdown labeled external link: [label](https://...) or [label](http://...)
        if bytes[i] == b'['
            && !text[i..].starts_with("[[")
            && !(i > 0 && bytes[i - 1] == b'!')
            && let Some(mid) = text[i + 1..].find("](")
        {
            let label = &text[i + 1..i + 1 + mid];
            if !label.is_empty()
                && !label.contains(']')
                && !label.contains('\n')
                && let Some(end_rel) = text[i + 1 + mid + 2..].find(')')
            {
                let url = text[i + 1 + mid + 2..i + 1 + mid + 2 + end_rel].trim();
                if is_safe_property_url(url) && !url.contains(char::is_whitespace) {
                    flush_plain(&mut plain, &mut spans);
                    spans.push(InlineSpan::ExternalLink {
                        label: label.to_owned(),
                        url: url.to_owned(),
                    });
                    i = i + 1 + mid + 2 + end_rel + 1;
                    continue;
                }
            }
        }
        // Multi-word tag: #[[multi word tag]]
        if text[i..].starts_with("#[[")
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && let Some(rel_end) = text[i + 3..].find("]]")
        {
            let tag = &text[i + 3..i + 3 + rel_end];
            if !tag.is_empty() {
                flush_plain(&mut plain, &mut spans);
                links.push(OutlinerLink {
                    kind: OutlinerLinkKind::Tag,
                    target: tag.to_owned(),
                });
                spans.push(InlineSpan::Tag(tag.to_owned()));
                i += 3 + rel_end + 2;
                continue;
            }
        }
        if text[i..].starts_with("[[")
            && let Some(rel_end) = text[i + 2..].find("]]")
        {
            let target = &text[i + 2..i + 2 + rel_end];
            if !target.is_empty() {
                flush_plain(&mut plain, &mut spans);
                let kind = if target.to_ascii_lowercase().starts_with("plan/") {
                    OutlinerLinkKind::Plan
                } else {
                    OutlinerLinkKind::Page
                };
                links.push(OutlinerLink {
                    kind,
                    target: target.to_owned(),
                });
                spans.push(InlineSpan::WikiLink(target.to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
        }
        if text[i..].starts_with("((")
            && let Some(rel_end) = text[i + 2..].find("))")
        {
            let uuid = &text[i + 2..i + 2 + rel_end];
            if !uuid.is_empty() {
                flush_plain(&mut plain, &mut spans);
                links.push(OutlinerLink {
                    kind: OutlinerLinkKind::Block,
                    target: uuid.to_owned(),
                });
                spans.push(InlineSpan::BlockRef(uuid.to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
        }
        if text[i..].starts_with("{{")
            && let Some(rel_end) = text[i + 2..].find("}}")
        {
            let macro_body = text[i + 2..i + 2 + rel_end].trim();
            if let Some(arg) = macro_body.strip_prefix("embed-code ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::EmbedCode(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("embed-thread ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::EmbedThread(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("embed-terminal ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::EmbedTerminal(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("embed ") {
                let target = arg.trim();
                if let Some(page) = target.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
                    && !page.is_empty()
                {
                    flush_plain(&mut plain, &mut spans);
                    links.push(OutlinerLink {
                        kind: OutlinerLinkKind::Page,
                        target: page.to_owned(),
                    });
                    spans.push(InlineSpan::EmbedPage(page.to_owned()));
                    i += 2 + rel_end + 2;
                    continue;
                }
                if let Some(uuid) = target.strip_prefix("((").and_then(|s| s.strip_suffix("))"))
                    && !uuid.is_empty()
                {
                    flush_plain(&mut plain, &mut spans);
                    links.push(OutlinerLink {
                        kind: OutlinerLinkKind::Block,
                        target: uuid.to_owned(),
                    });
                    spans.push(InlineSpan::EmbedBlock(uuid.to_owned()));
                    i += 2 + rel_end + 2;
                    continue;
                }
            }
            if let Some(arg) = macro_body.strip_prefix("cloze ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Cloze(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("query ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Query(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("video ") {
                let url = arg.trim();
                if is_safe_property_url(url) && !url.contains(char::is_whitespace) {
                    flush_plain(&mut plain, &mut spans);
                    spans.push(InlineSpan::Video(url.to_owned()));
                    i += 2 + rel_end + 2;
                    continue;
                }
            }
            if let Some(arg) = macro_body.strip_prefix("renderer ") {
                let spec = arg.trim();
                if !spec.is_empty() && spec.len() <= 128 {
                    flush_plain(&mut plain, &mut spans);
                    spans.push(InlineSpan::Renderer(spec.to_owned()));
                    i += 2 + rel_end + 2;
                    continue;
                }
            }
            if !macro_body.is_empty() {
                let (raw_name, rest_args) = macro_body
                    .split_once(char::is_whitespace)
                    .unwrap_or((macro_body, ""));
                if is_valid_macro_name(raw_name) {
                    let args: Vec<String> = if rest_args.trim().is_empty() {
                        Vec::new()
                    } else {
                        rest_args
                            .split(',')
                            .take(9)
                            .map(|a| a.trim().to_owned())
                            .collect()
                    };
                    flush_plain(&mut plain, &mut spans);
                    spans.push(InlineSpan::Macro {
                        name: raw_name.to_ascii_lowercase(),
                        args,
                    });
                    i += 2 + rel_end + 2;
                    continue;
                }
            }
        }
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) && i + 1 < bytes.len()
        {
            let rest = &text[i + 1..];
            let len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/')))
                .unwrap_or(rest.len());
            if len > 0 {
                let tag = &rest[..len];
                flush_plain(&mut plain, &mut spans);
                links.push(OutlinerLink {
                    kind: OutlinerLinkKind::Tag,
                    target: tag.to_owned(),
                });
                spans.push(InlineSpan::Tag(tag.to_owned()));
                i += 1 + len;
                continue;
            }
        }
        if text[i..].starts_with("==")
            && let Some(rel_end) = text[i + 2..].find("==")
            && rel_end > 0
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Highlight(
                text[i + 2..i + 2 + rel_end].to_owned(),
            ));
            i += 2 + rel_end + 2;
            continue;
        }
        if text[i..].starts_with("~~")
            && let Some(rel_end) = text[i + 2..].find("~~")
            && rel_end > 0
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Strike(text[i + 2..i + 2 + rel_end].to_owned()));
            i += 2 + rel_end + 2;
            continue;
        }
        if text[i..].starts_with("**")
            && let Some(rel_end) = text[i + 2..].find("**")
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Bold(text[i + 2..i + 2 + rel_end].to_owned()));
            i += 2 + rel_end + 2;
            continue;
        }
        if bytes[i] == b'*'
            && let Some(rel_end) = text[i + 1..].find('*')
            && rel_end > 0
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Italic(text[i + 1..i + 1 + rel_end].to_owned()));
            i += 1 + rel_end + 1;
            continue;
        }
        if (text[i..].starts_with("https://") || text[i..].starts_with("http://"))
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            let rest = &text[i..];
            let len = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let url = &rest[..len];
            if is_safe_property_url(url) {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Url(url.to_owned()));
                i += len;
                continue;
            }
        }
        if let Some(ch) = text[i..].chars().next() {
            plain.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    flush_plain(&mut plain, &mut spans);
    (spans, links)
}

/// Parses a Markdown document slice into a lossless dual-grammar [`BlockTree`].
pub fn parse_outliner(rel_path: &str, in_marked_vault: bool, text: &str) -> BlockTree {
    let grammar = detect_document_grammar(rel_path, in_marked_vault, text);
    if text.len() > MAX_OUTLINER_BYTES {
        return BlockTree {
            grammar,
            raw_fallback: true,
            page_properties: Vec::new(),
            blocks: Vec::new(),
        };
    }

    if grammar == DocumentGrammar::OrgOutliner {
        return parse_org_outliner(text);
    }

    let mut page_properties: Vec<BlockProperty> = Vec::new();
    let mut blocks: Vec<OutlinerBlock> = Vec::new();
    let mut stack: Vec<(u16, usize)> = Vec::new();
    let mut line_start_byte = 0usize;
    let mut in_fence = false;

    for (line_idx, raw_seg) in text.split_inclusive('\n').enumerate() {
        let content_no_nl = raw_seg
            .strip_suffix("\r\n")
            .or_else(|| raw_seg.strip_suffix('\n'))
            .unwrap_or(raw_seg);
        let seg_end = line_start_byte + raw_seg.len();
        let trimmed = content_no_nl.trim();

        match grammar {
            DocumentGrammar::BulletOutliner => {
                let is_fence_delim = trimmed.starts_with("```") || trimmed.starts_with("~~~");
                let (indent_bytes, depth) = leading_indent_cols(content_no_nl);
                let after_indent = &content_no_nl[indent_bytes..];
                if !in_fence
                    && let Some(rest) = after_indent
                        .strip_prefix("- ")
                        .or_else(|| after_indent.strip_prefix("* "))
                        .or_else(|| (after_indent == "-" || after_indent == "*").then_some(""))
                {
                    while stack.last().is_some_and(|(d, _)| *d >= depth) {
                        stack.pop();
                    }
                    let parent = stack.last().map(|(_, idx)| *idx);
                    let marker_bytes = after_indent.len() - rest.len();
                    let body_start = line_start_byte + indent_bytes + marker_bytes;
                    let body_end = line_start_byte + content_no_nl.len();

                    let (task_state, after_task) = match TaskMarker::parse_leading(rest) {
                        Some((marker, len)) => (Some(marker), rest[len..].trim_start()),
                        None => (None, rest),
                    };
                    let priority = parse_priority(after_task);
                    let scheduled_ns = parse_planning_timestamp(rest, "SCHEDULED:");
                    let deadline_ns = parse_planning_timestamp(rest, "DEADLINE:");
                    let (spans, links) = parse_inline_and_links(rest);

                    let idx = blocks.len();
                    blocks.push(OutlinerBlock {
                        byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                        content_range: ByteOffset(body_start as u64)..ByteOffset(body_end as u64),
                        line_start: line_idx,
                        line_end: line_idx,
                        depth,
                        parent,
                        explicit_uuid: None,
                        task_state,
                        priority,
                        scheduled_ns,
                        deadline_ns,
                        properties: Vec::new(),
                        links,
                        spans,
                    });
                    stack.push((depth, idx));
                    if rest.trim_start().starts_with("```") || rest.trim_start().starts_with("~~~")
                    {
                        in_fence = true;
                    }
                } else if !in_fence && let Some(prop) = parse_property_line(trimmed) {
                    if let Some(last) = blocks.last_mut() {
                        if prop.key == "id" && !prop.value.is_empty() {
                            last.explicit_uuid = Some(prop.value.clone());
                        }
                        if prop.key == "alias" || prop.key == "aliases" {
                            for alias in prop.value.split(',') {
                                let a = alias.trim();
                                if !a.is_empty() {
                                    last.links.push(OutlinerLink {
                                        kind: OutlinerLinkKind::Alias,
                                        target: a.to_owned(),
                                    });
                                }
                            }
                        }
                        last.properties.push(prop);
                        last.byte_range.end = ByteOffset(seg_end as u64);
                        last.line_end = line_idx;
                    } else {
                        page_properties.push(prop);
                    }
                } else if (in_fence || is_fence_delim || !trimmed.is_empty())
                    && let Some(last) = blocks.last_mut()
                {
                    if is_fence_delim {
                        in_fence = !in_fence;
                    }
                    last.byte_range.end = ByteOffset(seg_end as u64);
                    last.content_range.end =
                        ByteOffset((line_start_byte + content_no_nl.len()) as u64);
                    last.line_end = line_idx;
                    if !in_fence && !is_fence_delim {
                        if last.scheduled_ns.is_none() {
                            last.scheduled_ns = parse_planning_timestamp(trimmed, "SCHEDULED:");
                        }
                        if last.deadline_ns.is_none() {
                            last.deadline_ns = parse_planning_timestamp(trimmed, "DEADLINE:");
                        }
                        let (extra_spans, extra_links) = parse_inline_and_links(trimmed);
                        last.spans.extend(extra_spans);
                        for link in extra_links {
                            if !last.links.contains(&link) {
                                last.links.push(link);
                            }
                        }
                    }
                }
            }
            DocumentGrammar::OrgOutliner => {}
            DocumentGrammar::ProseSections => {
                if !trimmed.is_empty() {
                    let body_end = line_start_byte + content_no_nl.len();
                    let (spans, links) = parse_inline_and_links(content_no_nl);
                    let mut properties = Vec::new();
                    if let Some(prop) = parse_property_line(trimmed) {
                        properties.push(prop);
                    }
                    blocks.push(OutlinerBlock {
                        byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                        content_range: ByteOffset(line_start_byte as u64)
                            ..ByteOffset(body_end as u64),
                        line_start: line_idx,
                        line_end: line_idx,
                        depth: 0,
                        parent: None,
                        explicit_uuid: None,
                        task_state: None,
                        priority: None,
                        scheduled_ns: parse_planning_timestamp(trimmed, "SCHEDULED:"),
                        deadline_ns: parse_planning_timestamp(trimmed, "DEADLINE:"),
                        properties,
                        links,
                        spans,
                    });
                }
            }
        }

        line_start_byte = seg_end;
    }

    BlockTree {
        grammar,
        raw_fallback: false,
        page_properties,
        blocks,
    }
}

/// Parses an Org-mode document inside a marked vault passively with zero Babel code execution.
pub fn parse_org_outliner(text: &str) -> BlockTree {
    if text.len() > MAX_OUTLINER_BYTES {
        return BlockTree {
            grammar: DocumentGrammar::OrgOutliner,
            raw_fallback: true,
            page_properties: Vec::new(),
            blocks: Vec::new(),
        };
    }

    let mut page_properties: Vec<BlockProperty> = Vec::new();
    let mut blocks: Vec<OutlinerBlock> = Vec::new();
    let mut stack: Vec<(u16, usize)> = Vec::new();
    let mut line_start_byte = 0usize;
    let mut in_props_drawer = false;
    let mut in_src_block = false;
    let mut seen_heading = false;

    for (line_idx, raw_seg) in text.split_inclusive('\n').enumerate() {
        let content_no_nl = raw_seg
            .strip_suffix("\r\n")
            .or_else(|| raw_seg.strip_suffix('\n'))
            .unwrap_or(raw_seg);
        let seg_end = line_start_byte + raw_seg.len();
        let trimmed = content_no_nl.trim();
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("#+BEGIN_SRC") {
            in_src_block = true;
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }
        if in_src_block {
            if upper.starts_with("#+END_SRC") {
                in_src_block = false;
            }
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }

        if upper == ":PROPERTIES:" {
            in_props_drawer = true;
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }
        if in_props_drawer {
            if upper == ":END:" {
                in_props_drawer = false;
            } else if let Some(rest) = trimmed.strip_prefix(':')
                && let Some((raw_k, raw_v)) = rest.split_once(':')
                && let Some(last) = blocks.last_mut()
            {
                let key = raw_k.trim().to_ascii_lowercase();
                let value = raw_v.trim().to_owned();
                if key == "id" && !value.is_empty() {
                    last.explicit_uuid = Some(value.clone());
                }
                if !key.is_empty() {
                    last.properties.push(BlockProperty {
                        key,
                        value,
                        prop_type: PropertyType::Text,
                    });
                }
            }
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }

        let stars = content_no_nl.bytes().take_while(|&b| b == b'*').count();
        if (1..=16).contains(&stars) && content_no_nl.as_bytes().get(stars) == Some(&b' ') {
            seen_heading = true;
            let depth = u16::try_from(stars - 1).unwrap_or(0);
            while stack.last().is_some_and(|(d, _)| *d >= depth) {
                stack.pop();
            }
            let parent = stack.last().map(|(_, idx)| *idx);
            let body_start = line_start_byte + stars + 1;
            let body_end = line_start_byte + content_no_nl.len();
            let rest = &content_no_nl[stars + 1..];

            let (task_state, after_task) = match TaskMarker::parse_leading(rest) {
                Some((marker, len)) => (Some(marker), rest[len..].trim_start()),
                None => (None, rest),
            };
            let priority = parse_priority(after_task);
            let (mut spans, mut links) = parse_org_inline(rest);
            parse_org_tags(rest, &mut spans, &mut links);

            let idx = blocks.len();
            blocks.push(OutlinerBlock {
                byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                content_range: ByteOffset(body_start as u64)..ByteOffset(body_end as u64),
                line_start: line_idx,
                line_end: line_idx,
                depth,
                parent,
                explicit_uuid: None,
                task_state,
                priority,
                scheduled_ns: parse_planning_timestamp(rest, "SCHEDULED:"),
                deadline_ns: parse_planning_timestamp(rest, "DEADLINE:"),
                properties: Vec::new(),
                links,
                spans,
            });
            stack.push((depth, idx));
        } else if let Some(title_val) = trimmed
            .strip_prefix("#+TITLE:")
            .or_else(|| trimmed.strip_prefix("#+title:"))
        {
            let body_end = line_start_byte + content_no_nl.len();
            let value = title_val.trim().to_owned();
            page_properties.push(BlockProperty {
                key: "title".to_owned(),
                value: value.clone(),
                prop_type: PropertyType::Text,
            });
            blocks.push(OutlinerBlock {
                byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                content_range: ByteOffset(line_start_byte as u64)..ByteOffset(body_end as u64),
                line_start: line_idx,
                line_end: line_idx,
                depth: 0,
                parent: None,
                explicit_uuid: None,
                task_state: None,
                priority: None,
                scheduled_ns: None,
                deadline_ns: None,
                properties: vec![BlockProperty {
                    key: "title".to_owned(),
                    value,
                    prop_type: PropertyType::Text,
                }],
                links: Vec::new(),
                spans: vec![InlineSpan::Text(content_no_nl.to_owned())],
            });
        } else if let Some(alias_val) = trimmed
            .strip_prefix("#+ALIAS:")
            .or_else(|| trimmed.strip_prefix("#+alias:"))
        {
            page_properties.push(BlockProperty {
                key: "alias".to_owned(),
                value: alias_val.trim().to_owned(),
                prop_type: PropertyType::Text,
            });
        } else if let Some(tag_val) = trimmed
            .strip_prefix("#+FILETAGS:")
            .or_else(|| trimmed.strip_prefix("#+filetags:"))
        {
            page_properties.push(BlockProperty {
                key: "tags".to_owned(),
                value: tag_val.trim().trim_matches(':').replace(':', ", "),
                prop_type: PropertyType::Text,
            });
        } else if !seen_heading
            && let Some(after_hash) = trimmed.strip_prefix("#+")
            && let Some((raw_kw, raw_val)) = after_hash.split_once(':')
        {
            let kw = raw_kw.trim();
            let kw_upper = kw.to_ascii_uppercase();
            if !kw_upper.starts_with("BEGIN_")
                && !kw_upper.starts_with("END_")
                && is_valid_property_key(kw)
            {
                page_properties.push(BlockProperty {
                    key: kw.to_ascii_lowercase(),
                    value: raw_val.trim().to_owned(),
                    prop_type: PropertyType::Text,
                });
            }
        } else if !trimmed.is_empty()
            && let Some(last) = blocks.last_mut()
        {
            if last.scheduled_ns.is_none() {
                last.scheduled_ns = parse_planning_timestamp(trimmed, "SCHEDULED:");
            }
            if last.deadline_ns.is_none() {
                last.deadline_ns = parse_planning_timestamp(trimmed, "DEADLINE:");
            }
            let (extra_spans, extra_links) = parse_org_inline(content_no_nl);
            last.spans.extend(extra_spans);
            for l in extra_links {
                if !last.links.contains(&l) {
                    last.links.push(l);
                }
            }
            parse_org_tags(content_no_nl, &mut last.spans, &mut last.links);
            last.byte_range.end = ByteOffset(seg_end as u64);
            last.content_range.end = ByteOffset((line_start_byte + content_no_nl.len()) as u64);
            last.line_end = line_idx;
        }

        line_start_byte = seg_end;
    }

    BlockTree {
        grammar: DocumentGrammar::OrgOutliner,
        raw_fallback: false,
        page_properties,
        blocks,
    }
}

fn parse_org_inline(text: &str) -> (Vec<InlineSpan>, Vec<OutlinerLink>) {
    let mut spans = Vec::new();
    let mut links = Vec::new();
    let mut buf = String::new();
    let mut i = 0usize;

    let flush = |buf: &mut String, spans: &mut Vec<InlineSpan>, links: &mut Vec<OutlinerLink>| {
        if !buf.is_empty() {
            let chunk = std::mem::take(buf);
            let (s, l) = parse_inline_and_links(&chunk);
            spans.extend(s);
            for link in l {
                if !links.contains(&link) {
                    links.push(link);
                }
            }
        }
    };

    while i < text.len() {
        if text[i..].starts_with("[[")
            && let Some(close_rel) = text[i + 2..].find("]]")
        {
            let inner = &text[i + 2..i + 2 + close_rel];
            let (target_raw, label_opt) = match inner.split_once("][") {
                Some((t, l)) => (t.trim(), Some(l.trim()).filter(|s| !s.is_empty())),
                None => (inner.trim(), None),
            };
            flush(&mut buf, &mut spans, &mut links);
            if let Some(id) = target_raw.strip_prefix("id:") {
                let id_clean = id.trim();
                if !id_clean.is_empty() {
                    let link = OutlinerLink {
                        kind: OutlinerLinkKind::Block,
                        target: id_clean.to_owned(),
                    };
                    if !links.contains(&link) {
                        links.push(link);
                    }
                    spans.push(InlineSpan::BlockRef(id_clean.to_owned()));
                }
            } else if let Some(asset_path) = normalize_vault_asset_rel_path(target_raw) {
                spans.push(InlineSpan::Image {
                    alt: label_opt.unwrap_or("").to_owned(),
                    path: asset_path,
                });
            } else if let Some(file_path) = target_raw.strip_prefix("file:") {
                let slug = file_path
                    .trim()
                    .rsplit('/')
                    .next()
                    .unwrap_or(file_path)
                    .trim_end_matches(".org")
                    .trim_end_matches(".md");
                if !slug.is_empty() {
                    let link = OutlinerLink {
                        kind: OutlinerLinkKind::Page,
                        target: slug.to_ascii_lowercase(),
                    };
                    if !links.contains(&link) {
                        links.push(link);
                    }
                    spans.push(InlineSpan::WikiLink(slug.to_owned()));
                }
            } else if is_safe_property_url(target_raw) {
                if let Some(label) = label_opt {
                    spans.push(InlineSpan::ExternalLink {
                        label: label.to_owned(),
                        url: target_raw.to_owned(),
                    });
                } else {
                    spans.push(InlineSpan::Url(target_raw.to_owned()));
                }
            } else if !target_raw.is_empty() {
                let link = OutlinerLink {
                    kind: OutlinerLinkKind::Page,
                    target: target_raw.to_ascii_lowercase(),
                };
                if !links.contains(&link) {
                    links.push(link);
                }
                spans.push(InlineSpan::WikiLink(target_raw.to_owned()));
            }
            i += 2 + close_rel + 2;
            continue;
        }
        if let Some(ch) = text[i..].chars().next() {
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    flush(&mut buf, &mut spans, &mut links);
    (spans, links)
}

fn parse_org_tags(text: &str, spans: &mut Vec<InlineSpan>, links: &mut Vec<OutlinerLink>) {
    let trimmed = text.trim_end();
    if let Some(last_ws) = trimmed.rfind(|c: char| c.is_whitespace()) {
        let tail = &trimmed[last_ws + 1..];
        if tail.len() >= 3 && tail.starts_with(':') && tail.ends_with(':') && !tail.contains(' ') {
            for tag in tail.trim_matches(':').split(':') {
                if !tag.is_empty()
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    let link = OutlinerLink {
                        kind: OutlinerLinkKind::Tag,
                        target: tag.to_ascii_lowercase(),
                    };
                    if !links.contains(&link) {
                        links.push(link);
                    }
                    spans.push(InlineSpan::Tag(tag.to_owned()));
                }
            }
        }
    }
}

/// Returns raw Markdown for focused/raw-mode blocks and styled spans for unfocused blocks.
pub fn live_preview_for_block<'a>(
    text: &'a str,
    block: &'a OutlinerBlock,
    is_focused: bool,
    raw_mode: bool,
) -> BlockPreview<'a> {
    if is_focused || raw_mode {
        let start = block.content_range.start.0 as usize;
        let end = (block.content_range.end.0 as usize).min(text.len());
        if start <= end && text.is_char_boundary(start) && text.is_char_boundary(end) {
            return BlockPreview::Raw(&text[start..end]);
        }
    }
    BlockPreview::Rendered(&block.spans)
}

/// Returns the exclusive block index of the subtree rooted at `block_idx`.
pub fn subtree_end_idx(tree: &BlockTree, block_idx: usize) -> usize {
    let Some(root) = tree.blocks.get(block_idx) else {
        return block_idx;
    };
    let mut end = block_idx + 1;
    while end < tree.blocks.len() && tree.blocks[end].depth > root.depth {
        end += 1;
    }
    end
}

fn subtree_byte_range(tree: &BlockTree, block_idx: usize) -> Option<(usize, usize)> {
    let start = tree.blocks.get(block_idx)?.byte_range.start.0 as usize;
    let end_idx = subtree_end_idx(tree, block_idx);
    let end = tree.blocks.get(end_idx - 1)?.byte_range.end.0 as usize;
    Some((start, end))
}

fn transform_lines_indent(slice: &str, add: bool) -> Option<String> {
    let mut out = String::with_capacity(slice.len() + if add { 16 } else { 0 });
    for seg in slice.split_inclusive('\n') {
        if add {
            if seg == "\n" || seg == "\r\n" {
                out.push_str(seg);
            } else {
                out.push_str("  ");
                out.push_str(seg);
            }
        } else if let Some(rest) = seg.strip_prefix("  ") {
            out.push_str(rest);
        } else if let Some(rest) = seg.strip_prefix('\t').or_else(|| seg.strip_prefix(' ')) {
            out.push_str(rest);
        } else {
            out.push_str(seg);
        }
    }
    if out == slice { None } else { Some(out) }
}

fn transform_org_headlines(slice: &str, demote: bool) -> Option<String> {
    let mut out = String::with_capacity(slice.len() + if demote { 8 } else { 0 });
    for seg in slice.split_inclusive('\n') {
        let stars = seg.bytes().take_while(|&b| b == b'*').count();
        if (1..=16).contains(&stars) && seg.as_bytes().get(stars) == Some(&b' ') {
            if demote {
                if stars >= 16 {
                    return None;
                }
                out.push('*');
                out.push_str(seg);
            } else if stars > 1 {
                out.push_str(&seg[1..]);
            } else {
                out.push_str(seg);
            }
        } else {
            out.push_str(seg);
        }
    }
    if out == slice { None } else { Some(out) }
}

/// Produces a minimal two-space indent [`TextEdit`] for a `BulletOutliner` block,
/// or demotes an `OrgOutliner` headline by one `*`.
pub fn indent_block_edit(tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.byte_range.start;
    match tree.grammar {
        DocumentGrammar::BulletOutliner => Some(TextEdit {
            range: start..start,
            replacement: String::from("  "),
        }),
        DocumentGrammar::OrgOutliner => {
            if usize::from(block.depth) + 1 >= 16 {
                return None;
            }
            Some(TextEdit {
                range: start..start,
                replacement: String::from("*"),
            })
        }
        DocumentGrammar::ProseSections => None,
    }
}

/// Produces a lossless indent [`TextEdit`] shifting a block and all descendants right by 2 spaces
/// (`BulletOutliner`) or demoting headlines by one `*` (`OrgOutliner`).
pub fn indent_subtree_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let (start, end) = subtree_byte_range(tree, block_idx)?;
    let slice = text.get(start..end)?;
    let replacement = match tree.grammar {
        DocumentGrammar::BulletOutliner => transform_lines_indent(slice, true)?,
        DocumentGrammar::OrgOutliner => transform_org_headlines(slice, true)?,
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Produces a minimal outdent [`TextEdit`] removing up to two leading spaces or one tab
/// (`BulletOutliner`), or promoting an `OrgOutliner` headline by one `*`.
pub fn outdent_block_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.byte_range.start.0 as usize;
    let slice = text.get(start..)?;
    let remove = match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            if slice.starts_with("  ") {
                2usize
            } else if slice.starts_with('\t') || slice.starts_with(' ') {
                1usize
            } else {
                return None;
            }
        }
        DocumentGrammar::OrgOutliner => {
            let stars = slice.bytes().take_while(|&b| b == b'*').count();
            if stars >= 2 && slice.as_bytes().get(stars) == Some(&b' ') {
                1usize
            } else {
                return None;
            }
        }
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset((start + remove) as u64),
        replacement: String::new(),
    })
}

/// Produces a lossless outdent [`TextEdit`] shifting a block and all descendants left by up to 2 spaces
/// (`BulletOutliner`) or promoting headlines by one `*` (`OrgOutliner`).
pub fn outdent_subtree_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let root = tree.blocks.get(block_idx)?;
    let (start, end) = subtree_byte_range(tree, block_idx)?;
    let slice = text.get(start..end)?;
    let replacement = match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            if !(slice.starts_with(' ') || slice.starts_with('\t')) && root.depth == 0 {
                return None;
            }
            transform_lines_indent(slice, false)?
        }
        DocumentGrammar::OrgOutliner => {
            if root.depth == 0 {
                return None;
            }
            transform_org_headlines(slice, false)?
        }
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Swaps a block subtree with the preceding sibling subtree at the same depth.
pub fn move_subtree_up_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let depth = tree.blocks.get(block_idx)?.depth;
    let mut prev_idx = block_idx;
    while prev_idx > 0 {
        prev_idx -= 1;
        let d = tree.blocks[prev_idx].depth;
        if d < depth {
            return None;
        }
        if d == depth {
            let (prev_start, prev_end) = subtree_byte_range(tree, prev_idx)?;
            let (cur_start, cur_end) = subtree_byte_range(tree, block_idx)?;
            let prev_slice = text.get(prev_start..prev_end)?;
            let cur_slice = text.get(cur_start..cur_end)?;
            let between = text.get(prev_end..cur_start)?;
            let mut replacement = String::with_capacity(cur_end - prev_start);
            if !cur_slice.ends_with('\n') && prev_slice.ends_with('\n') {
                replacement.push_str(cur_slice);
                replacement.push('\n');
                replacement.push_str(between);
                replacement.push_str(prev_slice.trim_end_matches('\n'));
            } else {
                replacement.push_str(cur_slice);
                replacement.push_str(between);
                replacement.push_str(prev_slice);
            }
            return Some(TextEdit {
                range: ByteOffset(prev_start as u64)..ByteOffset(cur_end as u64),
                replacement,
            });
        }
    }
    None
}

/// Swaps a block subtree with the following sibling subtree at the same depth.
pub fn move_subtree_down_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let depth = tree.blocks.get(block_idx)?.depth;
    let next_idx = subtree_end_idx(tree, block_idx);
    let next = tree.blocks.get(next_idx)?;
    if next.depth != depth {
        return None;
    }
    move_subtree_up_edit(text, tree, next_idx)
}

/// Inserts a new sibling bullet (`BulletOutliner`) or headline (`OrgOutliner`) after `block_idx`'s subtree.
pub fn insert_sibling_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    initial_body: &str,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let root = tree.blocks.get(block_idx)?;
    let (_, sub_end) = subtree_byte_range(tree, block_idx)?;
    let needs_leading_nl = sub_end > 0
        && !text
            .as_bytes()
            .get(sub_end - 1)
            .is_some_and(|b| *b == b'\n');
    let mut replacement = String::new();
    if needs_leading_nl {
        replacement.push('\n');
    }
    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let lead_bytes = root.byte_range.start.0 as usize;
            let indent_len = text
                .get(lead_bytes..)
                .map(|s| s.bytes().take_while(|&b| b == b' ' || b == b'\t').count())
                .unwrap_or(0);
            let indent = text.get(lead_bytes..lead_bytes + indent_len).unwrap_or("");
            replacement.push_str(indent);
            replacement.push_str("- ");
        }
        DocumentGrammar::OrgOutliner => {
            let stars = (usize::from(root.depth) + 1).clamp(1, 16);
            for _ in 0..stars {
                replacement.push('*');
            }
            replacement.push(' ');
        }
        DocumentGrammar::ProseSections => return None,
    }
    replacement.push_str(initial_body);
    replacement.push('\n');
    Some(TextEdit {
        range: ByteOffset(sub_end as u64)..ByteOffset(sub_end as u64),
        replacement,
    })
}

/// Returns ancestor block indices from root down to `block_idx` (inclusive).
pub fn block_ancestor_chain(tree: &BlockTree, block_idx: usize) -> Vec<usize> {
    if block_idx >= tree.blocks.len() {
        return Vec::new();
    }
    let mut chain = Vec::new();
    let mut cur = Some(block_idx);
    let mut steps = 0usize;
    while let Some(idx) = cur {
        if steps >= tree.blocks.len() || idx >= tree.blocks.len() {
            break;
        }
        chain.push(idx);
        steps += 1;
        cur = tree.blocks[idx].parent.filter(|&anc| anc < idx);
    }
    chain.reverse();
    chain
}

/// Inserts a new child bullet (`BulletOutliner`) or headline (`OrgOutliner`) at end of `block_idx`'s subtree.
pub fn insert_child_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    initial_body: &str,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    if initial_body.contains('\n')
        || initial_body.contains('\r')
        || initial_body.chars().any(srx_proto::is_invisible_or_control)
    {
        return None;
    }
    let root = tree.blocks.get(block_idx)?;
    let (_, sub_end) = subtree_byte_range(tree, block_idx)?;
    let needs_leading_nl = sub_end > 0
        && !text
            .as_bytes()
            .get(sub_end - 1)
            .is_some_and(|b| *b == b'\n');
    let mut replacement = String::new();
    if needs_leading_nl {
        replacement.push('\n');
    }
    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let lead_bytes = root.byte_range.start.0 as usize;
            let indent_len = text
                .get(lead_bytes..)
                .map(|s| s.bytes().take_while(|&b| b == b' ' || b == b'\t').count())
                .unwrap_or(0);
            let indent = text.get(lead_bytes..lead_bytes + indent_len).unwrap_or("");
            replacement.push_str(indent);
            replacement.push_str("  - ");
        }
        DocumentGrammar::OrgOutliner => {
            let stars = (usize::from(root.depth) + 2).clamp(2, 16);
            for _ in 0..stars {
                replacement.push('*');
            }
            replacement.push(' ');
        }
        DocumentGrammar::ProseSections => return None,
    }
    replacement.push_str(initial_body);
    replacement.push('\n');
    Some(TextEdit {
        range: ByteOffset(sub_end as u64)..ByteOffset(sub_end as u64),
        replacement,
    })
}

/// Output format for [`export_clean_outliner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanExportFormat {
    /// Clean Markdown without internal drawers or properties; Org `#+BEGIN_SRC` becomes fenced code.
    Markdown,
    /// Plain text with inline formatting markers stripped.
    PlainText,
}

fn is_internal_export_property(key: &str) -> bool {
    matches!(
        key,
        "id" | "collapsed"
            | "template"
            | "template-including-parent"
            | "logseq.order-list-type"
            | "heading"
            | "card-last-interval"
            | "card-repeats"
            | "card-ease-factor"
            | "card-next-schedule"
            | "card-last-reviewed"
            | "card-last-score"
            | "filters"
            | "query-table"
            | "query-properties"
            | "query-sort-by"
            | "query-sort-desc"
    )
}

fn flatten_spans_plain_text(spans: &[InlineSpan]) -> String {
    let mut out = String::new();
    for span in spans {
        match span {
            InlineSpan::Text(s)
            | InlineSpan::Bold(s)
            | InlineSpan::Italic(s)
            | InlineSpan::Code(s)
            | InlineSpan::Highlight(s)
            | InlineSpan::Strike(s)
            | InlineSpan::Cloze(s)
            | InlineSpan::WikiLink(s)
            | InlineSpan::Url(s)
            | InlineSpan::Math(s)
            | InlineSpan::DisplayMath(s)
            | InlineSpan::Video(s)
            | InlineSpan::Renderer(s)
            | InlineSpan::EmbedPage(s)
            | InlineSpan::EmbedBlock(s)
            | InlineSpan::EmbedCode(s)
            | InlineSpan::EmbedThread(s)
            | InlineSpan::EmbedTerminal(s)
            | InlineSpan::Query(s) => out.push_str(s),
            InlineSpan::Tag(t) => {
                out.push('#');
                out.push_str(t);
            }
            InlineSpan::BlockRef(id) => {
                out.push_str("((");
                out.push_str(id);
                out.push_str("))");
            }
            InlineSpan::Macro { name, args } => {
                out.push_str(name);
                if !args.is_empty() {
                    out.push(' ');
                    out.push_str(&args.join(", "));
                }
            }
            InlineSpan::Image { alt, path } => {
                if alt.trim().is_empty() {
                    out.push_str(path);
                } else {
                    out.push_str(alt.trim());
                }
            }
            InlineSpan::ExternalLink { label, .. } => out.push_str(label),
        }
    }
    out
}

fn strip_drawers_and_internal_props(
    raw: &str,
    format: CleanExportFormat,
    in_org: bool,
) -> Vec<String> {
    let mut kept = Vec::new();
    let mut in_drawer = false;
    let mut in_code = false;
    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if !in_code {
            if upper == ":LOGBOOK:" || upper == ":PROPERTIES:" {
                in_drawer = true;
                continue;
            }
            if in_drawer {
                if upper == ":END:" {
                    in_drawer = false;
                }
                continue;
            }
            if let Some((k, _)) = trimmed.split_once("::")
                && is_internal_export_property(&k.trim().to_ascii_lowercase())
            {
                continue;
            }
        }
        if in_org && upper.starts_with("#+BEGIN_SRC") {
            in_code = true;
            if format == CleanExportFormat::Markdown {
                let lang = trimmed["#+BEGIN_SRC".len()..]
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                kept.push(format!("```{lang}"));
            }
            continue;
        }
        if in_org && upper.starts_with("#+END_SRC") {
            in_code = false;
            if format == CleanExportFormat::Markdown {
                kept.push("```".to_owned());
            }
            continue;
        }
        if trimmed.starts_with("```") {
            in_code = !in_code;
            if format == CleanExportFormat::Markdown {
                kept.push(trimmed.to_owned());
            }
            continue;
        }
        if !in_code && trimmed.is_empty() {
            continue;
        }
        kept.push(line.to_owned());
    }
    kept
}

/// Exports a clean Markdown or plain-text view of a vault note or zoomed subtree.
///
/// Strips internal Logseq properties, `:LOGBOOK:`/`:PROPERTIES:` drawers, and converts
/// Org `#+BEGIN_SRC` blocks to fenced Markdown code blocks when exporting as Markdown.
pub fn export_clean_outliner(
    rel_path: &str,
    text: &str,
    zoom_block: Option<usize>,
    format: CleanExportFormat,
) -> String {
    let tree = parse_outliner(rel_path, true, text);
    let in_org = matches!(tree.grammar, DocumentGrammar::OrgOutliner);
    let mut out = String::new();
    if zoom_block.is_none()
        && let Some(title_prop) = tree
            .page_properties
            .iter()
            .find(|p| p.key.eq_ignore_ascii_case("title") && !p.value.trim().is_empty())
    {
        match format {
            CleanExportFormat::Markdown => {
                out.push_str("# ");
                out.push_str(title_prop.value.trim());
                out.push_str("\n\n");
            }
            CleanExportFormat::PlainText => {
                out.push_str(title_prop.value.trim());
                out.push_str("\n\n");
            }
        }
    }
    if tree.blocks.is_empty() {
        for line in strip_drawers_and_internal_props(text, format, in_org) {
            out.push_str(&line);
            out.push('\n');
        }
        return out;
    }
    let valid_zoom = zoom_block.filter(|&z| z < tree.blocks.len());
    let (start_idx, end_idx, base_depth) = match valid_zoom {
        Some(z) => (z, subtree_end_idx(&tree, z), tree.blocks[z].depth),
        None => (0, tree.blocks.len(), 0),
    };
    for block in &tree.blocks[start_idx..end_idx] {
        let rel_depth = usize::from(block.depth.saturating_sub(base_depth));
        let lead = "  ".repeat(rel_depth);
        let cont_lead = "  ".repeat(rel_depth + 1);
        let b_start = (block.content_range.start.0 as usize).min(text.len());
        let b_end = (block.byte_range.end.0 as usize).min(text.len());
        let slice = text.get(b_start..b_end).unwrap_or("");
        let lines = strip_drawers_and_internal_props(slice, format, in_org);
        if let Some((first, rest)) = lines.split_first() {
            let render_line = |l: &str| match format {
                CleanExportFormat::Markdown => l.trim_start().to_owned(),
                CleanExportFormat::PlainText => {
                    flatten_spans_plain_text(&parse_inline_and_links(l.trim_start()).0)
                }
            };
            out.push_str(&lead);
            out.push_str("- ");
            out.push_str(&render_line(first));
            out.push('\n');
            for extra in rest {
                out.push_str(&cont_lead);
                out.push_str(&render_line(extra));
                out.push('\n');
            }
        }
    }
    out
}

/// Redaction placeholder returned when a transclusion target contains a secret.
pub const TRANSCLUSION_SECRET_REDACTED: &str = "[Secret content redacted]";
/// Placeholder returned when a transclusion hits a cycle or `MAX_TRANSCLUSION_DEPTH`.
pub const TRANSCLUSION_CYCLE_OR_DEPTH: &str = "[Cycle or depth limit reached]";
/// Maximum number of resolved transclusion entries returned for one page.
pub const MAX_RESOLVED_TRANSCLUSIONS: usize = 64;
/// Maximum number of cleaned lines captured in one transclusion preview.
pub const MAX_TRANSCLUSION_PREVIEW_LINES: usize = 8;
/// Maximum byte length of one resolved transclusion preview (UTF-8 boundary safe).
pub const MAX_TRANSCLUSION_PREVIEW_BYTES: usize = 512;
const MAX_TRANSCLUSION_VAULT_NOTES: usize = 512;

/// One resolved, secret-checked, cycle-bounded transclusion target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransclusionTarget {
    pub rel_path: String,
    pub block_idx: Option<usize>,
    pub text: String,
    pub secret_redacted: bool,
}

/// Returns `true` when any block contains a `((uuid))`, `{{embed ((uuid))}}`, or `{{embed [[Page]]}}` span.
pub fn tree_has_transclusions(tree: &BlockTree) -> bool {
    tree.blocks.iter().any(|b| {
        b.spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::BlockRef(_) | InlineSpan::EmbedBlock(_) | InlineSpan::EmbedPage(_)
            )
        })
    })
}

/// Canonical lookup key for an inline block reference `((uuid))`.
pub fn transclusion_block_key(uuid: &str) -> String {
    format!("(({}))", uuid.trim())
}

/// Canonical lookup key for a subtree block embed `{{embed ((uuid))}}`.
pub fn transclusion_embed_block_key(uuid: &str) -> String {
    format!("embed:(({}))", uuid.trim())
}

/// Canonical lookup key for a page embed `{{embed [[Page]]}}`.
pub fn transclusion_page_key(page: &str) -> String {
    format!("[[{}]]", page.trim().to_ascii_lowercase())
}

fn truncate_utf8_preview(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let budget = max_bytes.saturating_sub(3);
    let mut end = budget.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].trim_end().to_owned();
    out.push_str("...");
    out
}

fn slug_keys_for_rel_path(rel_path: &str) -> Vec<String> {
    let norm = rel_path.trim().replace('\\', "/");
    let stripped = norm
        .strip_prefix("pages/")
        .or_else(|| norm.strip_prefix("journals/"))
        .unwrap_or(&norm);
    let stem = stripped
        .strip_suffix(".md")
        .or_else(|| stripped.strip_suffix(".org"))
        .unwrap_or(stripped)
        .trim()
        .to_ascii_lowercase();
    if stem.is_empty() {
        return Vec::new();
    }
    let mut keys = vec![stem.clone()];
    let ns = stem.replace("___", "/");
    if ns != stem {
        keys.push(ns);
    }
    keys
}

struct TransclusionIndex<'a> {
    notes: std::collections::BTreeMap<String, (&'a str, BlockTree)>,
    uuid_index: std::collections::BTreeMap<String, (String, usize)>,
    page_index: std::collections::BTreeMap<String, String>,
    secret_cache: std::collections::BTreeMap<String, bool>,
}

impl<'a> TransclusionIndex<'a> {
    fn is_secret_note<F>(&mut self, rel_path: &str, is_secret: &F) -> bool
    where
        F: Fn(&str) -> bool,
    {
        if let Some(&cached) = self.secret_cache.get(rel_path) {
            return cached;
        }
        let secret = self
            .notes
            .get(rel_path)
            .is_some_and(|(text, _)| is_secret(text));
        self.secret_cache.insert(rel_path.to_owned(), secret);
        secret
    }

    fn expand_lines<F>(
        &mut self,
        lines: &[String],
        remaining_depth: u8,
        visited: &mut std::collections::BTreeSet<String>,
        is_secret: &F,
    ) -> Vec<String>
    where
        F: Fn(&str) -> bool,
    {
        let mut rendered = Vec::new();
        for line in lines.iter().take(MAX_TRANSCLUSION_PREVIEW_LINES) {
            let (spans, _) = parse_inline_and_links(line.trim_start());
            let mut out = String::new();
            for span in &spans {
                match span {
                    InlineSpan::BlockRef(uuid) => {
                        let resolved = self
                            .resolve_block(uuid, false, remaining_depth, visited, is_secret)
                            .map(|t| t.text)
                            .unwrap_or_else(|| format!("(({}))", uuid.trim()));
                        out.push_str(&resolved);
                    }
                    InlineSpan::EmbedBlock(uuid) => {
                        let resolved = self
                            .resolve_block(uuid, true, remaining_depth, visited, is_secret)
                            .map(|t| t.text.replace('\n', " | "))
                            .unwrap_or_else(|| format!("(({}))", uuid.trim()));
                        out.push_str(&resolved);
                    }
                    InlineSpan::EmbedPage(page) => {
                        let resolved = self
                            .resolve_page(page, remaining_depth, visited, is_secret)
                            .map(|t| t.text.replace('\n', " | "))
                            .unwrap_or_else(|| format!("[[{}]]", page.trim()));
                        out.push_str(&resolved);
                    }
                    other => out.push_str(&flatten_spans_plain_text(std::slice::from_ref(other))),
                }
            }
            let trimmed = out.trim();
            if !trimmed.is_empty() {
                rendered.push(trimmed.to_owned());
            }
        }
        rendered
    }

    fn resolve_block<F>(
        &mut self,
        uuid: &str,
        include_children: bool,
        remaining_depth: u8,
        visited: &mut std::collections::BTreeSet<String>,
        is_secret: &F,
    ) -> Option<TransclusionTarget>
    where
        F: Fn(&str) -> bool,
    {
        let id = uuid.trim();
        if id.is_empty() {
            return None;
        }
        let (rel_path, block_idx) = self.uuid_index.get(id)?.clone();
        if self.is_secret_note(&rel_path, is_secret) {
            return Some(TransclusionTarget {
                rel_path,
                block_idx: Some(block_idx),
                text: TRANSCLUSION_SECRET_REDACTED.to_owned(),
                secret_redacted: true,
            });
        }
        let visit_key = format!("b:{id}");
        if remaining_depth == 0 || !visited.insert(visit_key.clone()) {
            return Some(TransclusionTarget {
                rel_path,
                block_idx: Some(block_idx),
                text: TRANSCLUSION_CYCLE_OR_DEPTH.to_owned(),
                secret_redacted: false,
            });
        }
        let raw_lines = {
            let (text, tree) = self.notes.get(&rel_path)?;
            let in_org = matches!(tree.grammar, DocumentGrammar::OrgOutliner);
            let end_idx = if include_children {
                subtree_end_idx(tree, block_idx)
            } else {
                block_idx.saturating_add(1).min(tree.blocks.len())
            };
            let mut collected = Vec::new();
            for block in &tree.blocks[block_idx..end_idx] {
                let b_start = (block.content_range.start.0 as usize).min(text.len());
                let b_end = (block.byte_range.end.0 as usize).min(text.len());
                let slice = text.get(b_start..b_end).unwrap_or("");
                for l in
                    strip_drawers_and_internal_props(slice, CleanExportFormat::PlainText, in_org)
                {
                    collected.push(l);
                    if collected.len() >= MAX_TRANSCLUSION_PREVIEW_LINES {
                        break;
                    }
                }
                if collected.len() >= MAX_TRANSCLUSION_PREVIEW_LINES {
                    break;
                }
            }
            collected
        };
        let rendered = self.expand_lines(&raw_lines, remaining_depth - 1, visited, is_secret);
        visited.remove(&visit_key);
        let sep = if include_children { "\n" } else { " " };
        let preview = truncate_utf8_preview(&rendered.join(sep), MAX_TRANSCLUSION_PREVIEW_BYTES);
        Some(TransclusionTarget {
            rel_path,
            block_idx: Some(block_idx),
            text: preview,
            secret_redacted: false,
        })
    }

    fn resolve_page<F>(
        &mut self,
        page: &str,
        remaining_depth: u8,
        visited: &mut std::collections::BTreeSet<String>,
        is_secret: &F,
    ) -> Option<TransclusionTarget>
    where
        F: Fn(&str) -> bool,
    {
        let key = page.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let rel_path = self.page_index.get(&key)?.clone();
        if self.is_secret_note(&rel_path, is_secret) {
            return Some(TransclusionTarget {
                rel_path,
                block_idx: None,
                text: TRANSCLUSION_SECRET_REDACTED.to_owned(),
                secret_redacted: true,
            });
        }
        let visit_key = format!("p:{}", rel_path.to_ascii_lowercase());
        if remaining_depth == 0 || !visited.insert(visit_key.clone()) {
            return Some(TransclusionTarget {
                rel_path,
                block_idx: None,
                text: TRANSCLUSION_CYCLE_OR_DEPTH.to_owned(),
                secret_redacted: false,
            });
        }
        let raw_lines = {
            let (text, tree) = self.notes.get(&rel_path)?;
            let in_org = matches!(tree.grammar, DocumentGrammar::OrgOutliner);
            let mut collected = Vec::new();
            if tree.blocks.is_empty() {
                for l in
                    strip_drawers_and_internal_props(text, CleanExportFormat::PlainText, in_org)
                {
                    collected.push(l);
                    if collected.len() >= MAX_TRANSCLUSION_PREVIEW_LINES {
                        break;
                    }
                }
            } else {
                for block in &tree.blocks {
                    let b_start = (block.content_range.start.0 as usize).min(text.len());
                    let b_end = (block.byte_range.end.0 as usize).min(text.len());
                    let slice = text.get(b_start..b_end).unwrap_or("");
                    for l in strip_drawers_and_internal_props(
                        slice,
                        CleanExportFormat::PlainText,
                        in_org,
                    ) {
                        collected.push(l);
                        if collected.len() >= MAX_TRANSCLUSION_PREVIEW_LINES {
                            break;
                        }
                    }
                    if collected.len() >= MAX_TRANSCLUSION_PREVIEW_LINES {
                        break;
                    }
                }
            }
            collected
        };
        let rendered = self.expand_lines(&raw_lines, remaining_depth - 1, visited, is_secret);
        visited.remove(&visit_key);
        let preview = truncate_utf8_preview(&rendered.join("\n"), MAX_TRANSCLUSION_PREVIEW_BYTES);
        Some(TransclusionTarget {
            rel_path,
            block_idx: None,
            text: preview,
            secret_redacted: false,
        })
    }
}

/// Resolves `((uuid))`, `{{embed ((uuid))}}`, and `{{embed [[Page]]}}` transclusions across vault notes.
///
/// Enforces `max_depth` clamped to `1..=MAX_TRANSCLUSION_DEPTH`, branch-scoped cycle detection,
/// alias page-property lookup, drawer stripping, preview size caps, and fail-closed secret redaction.
pub fn resolve_vault_transclusions<F>(
    tree: &BlockTree,
    _active_rel_path: &str,
    vault_notes: &std::collections::BTreeMap<String, String>,
    max_depth: u8,
    is_secret: F,
) -> std::collections::BTreeMap<String, TransclusionTarget>
where
    F: Fn(&str) -> bool,
{
    let mut results = std::collections::BTreeMap::new();
    if !tree_has_transclusions(tree) {
        return results;
    }
    let depth_limit = max_depth.clamp(1, MAX_TRANSCLUSION_DEPTH);
    let mut index = TransclusionIndex {
        notes: std::collections::BTreeMap::new(),
        uuid_index: std::collections::BTreeMap::new(),
        page_index: std::collections::BTreeMap::new(),
        secret_cache: std::collections::BTreeMap::new(),
    };
    for (rel_path, text) in vault_notes.iter().take(MAX_TRANSCLUSION_VAULT_NOTES) {
        if text.len() > MAX_OUTLINER_BYTES {
            continue;
        }
        let parsed = parse_outliner(rel_path, true, text);
        for (idx, block) in parsed.blocks.iter().enumerate() {
            if let Some(uuid) = block.explicit_uuid.as_deref() {
                let id = uuid.trim();
                if !id.is_empty() {
                    index
                        .uuid_index
                        .entry(id.to_owned())
                        .or_insert_with(|| (rel_path.clone(), idx));
                }
            }
        }
        for slug_key in slug_keys_for_rel_path(rel_path) {
            index
                .page_index
                .entry(slug_key)
                .or_insert_with(|| rel_path.clone());
        }
        for prop in &parsed.page_properties {
            if prop.key.eq_ignore_ascii_case("alias") || prop.key.eq_ignore_ascii_case("aliases") {
                for alias in prop.value.split(',') {
                    let a = alias.trim().to_ascii_lowercase();
                    if !a.is_empty() {
                        index
                            .page_index
                            .entry(a)
                            .or_insert_with(|| rel_path.clone());
                    }
                }
            }
        }
        index
            .notes
            .insert(rel_path.clone(), (text.as_str(), parsed));
    }

    for block in &tree.blocks {
        for span in &block.spans {
            if results.len() >= MAX_RESOLVED_TRANSCLUSIONS {
                return results;
            }
            match span {
                InlineSpan::BlockRef(uuid) => {
                    let key = transclusion_block_key(uuid);
                    if let std::collections::btree_map::Entry::Vacant(e) = results.entry(key) {
                        let mut visited = std::collections::BTreeSet::new();
                        if let Some(target) =
                            index.resolve_block(uuid, false, depth_limit, &mut visited, &is_secret)
                        {
                            e.insert(target);
                        }
                    }
                }
                InlineSpan::EmbedBlock(uuid) => {
                    let key = transclusion_embed_block_key(uuid);
                    if let std::collections::btree_map::Entry::Vacant(e) = results.entry(key) {
                        let mut visited = std::collections::BTreeSet::new();
                        if let Some(target) =
                            index.resolve_block(uuid, true, depth_limit, &mut visited, &is_secret)
                        {
                            e.insert(target);
                        }
                    }
                }
                InlineSpan::EmbedPage(page) => {
                    let key = transclusion_page_key(page);
                    if let std::collections::btree_map::Entry::Vacant(e) = results.entry(key) {
                        let mut visited = std::collections::BTreeSet::new();
                        if let Some(target) =
                            index.resolve_page(page, depth_limit, &mut visited, &is_secret)
                        {
                            e.insert(target);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    results
}

/// Maximum number of columns projected in a Logseq query table view.
pub const MAX_QUERY_TABLE_COLUMNS: usize = 8;
/// Maximum number of rows projected in a Logseq query table view.
pub const MAX_QUERY_TABLE_ROWS: usize = 200;
/// Maximum number of characters kept in one query table cell.
pub const MAX_QUERY_TABLE_CELL_CHARS: usize = 160;

/// Supported column identifiers for Logseq `query-table::` views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueryTableColumn {
    Page,
    Task,
    Priority,
    Due,
    Block,
    Path,
    Order,
}

impl QueryTableColumn {
    /// Parses a Logseq or CLI column token (e.g. `:page`, `priority`, `scheduled`).
    pub fn from_token(raw: &str) -> Option<Self> {
        let cleaned = raw.trim().trim_start_matches(':').to_ascii_lowercase();
        match cleaned.as_str() {
            "page" => Some(Self::Page),
            "task" | "marker" => Some(Self::Task),
            "priority" => Some(Self::Priority),
            "due" | "scheduled" | "deadline" => Some(Self::Due),
            "block" | "body" | "content" => Some(Self::Block),
            "path" => Some(Self::Path),
            "ord" | "order" => Some(Self::Order),
            _ => None,
        }
    }

    /// Canonical lowercase query-parameter key.
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::Page => "page",
            Self::Task => "task",
            Self::Priority => "priority",
            Self::Due => "due",
            Self::Block => "block",
            Self::Path => "path",
            Self::Order => "ord",
        }
    }

    /// Display column header.
    pub const fn header(self) -> &'static str {
        match self {
            Self::Page => "Page",
            Self::Task => "Task",
            Self::Priority => "Priority",
            Self::Due => "Due",
            Self::Block => "Block",
            Self::Path => "Path",
            Self::Order => "Ord",
        }
    }

    /// Default ordered column set when `query-properties::` is absent or empty.
    pub fn default_columns() -> Vec<Self> {
        vec![
            Self::Page,
            Self::Task,
            Self::Priority,
            Self::Due,
            Self::Block,
        ]
    }
}

/// Configuration parsed from Logseq `query-table::`, `query-properties::`, `query-sort-by::`,
/// and `query-sort-desc::` block properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryTableConfig {
    pub enabled: bool,
    pub columns: Vec<QueryTableColumn>,
    pub sort_by: Option<QueryTableColumn>,
    pub sort_desc: bool,
}

impl Default for QueryTableConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            columns: QueryTableColumn::default_columns(),
            sort_by: None,
            sort_desc: false,
        }
    }
}

/// One projected row inside a [`QueryTableProjection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryTableProjectedRow {
    pub slug: String,
    pub rel_path: String,
    pub ord: u32,
    pub cells: Vec<String>,
}

/// Sorted, bounded tabular projection of [`srx_proto::GraphQueryRow`] values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryTableProjection {
    pub columns: Vec<QueryTableColumn>,
    pub headers: Vec<String>,
    pub rows: Vec<QueryTableProjectedRow>,
}

/// Parses a Logseq `query-properties::` or comma-separated column spec into unique columns.
pub fn parse_query_columns_spec(raw: &str) -> Vec<QueryTableColumn> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['[', '('])
        .trim_end_matches([']', ')']);
    let mut cols = Vec::new();
    for tok in trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
        if cols.len() >= MAX_QUERY_TABLE_COLUMNS {
            break;
        }
        if let Some(col) = QueryTableColumn::from_token(tok)
            && !cols.contains(&col)
        {
            cols.push(col);
        }
    }
    if cols.is_empty() {
        QueryTableColumn::default_columns()
    } else {
        cols
    }
}

/// Extracts [`QueryTableConfig`] from an outliner block's properties.
pub fn parse_query_table_config(block: &OutlinerBlock) -> QueryTableConfig {
    let mut cfg = QueryTableConfig::default();
    for prop in &block.properties {
        let key = prop.key.trim().to_ascii_lowercase();
        let val = prop.value.trim();
        match key.as_str() {
            "query-table" => {
                cfg.enabled = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
            }
            "query-properties" => {
                cfg.columns = parse_query_columns_spec(val);
            }
            "query-sort-by" => {
                cfg.sort_by = QueryTableColumn::from_token(val);
            }
            "query-sort-desc" => {
                cfg.sort_desc = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
            }
            _ => {}
        }
    }
    cfg
}

/// Formats UTC epoch nanoseconds as `YYYY-MM-DD` (Howard Hinnant civil-from-days).
pub fn format_epoch_ns_ymd(ns: i64) -> String {
    let days = ns.div_euclid(1_000_000_000).div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn format_priority_cell(priority: Option<u8>) -> &'static str {
    match priority {
        Some(1) => "[#A]",
        Some(2) => "[#B]",
        Some(3) => "[#C]",
        _ => "-",
    }
}

fn sanitize_table_cell(raw: &str) -> String {
    let collapsed = raw.replace(['\r', '\n'], " ");
    let trimmed = collapsed.trim();
    let count = trimmed.chars().count();
    if count <= MAX_QUERY_TABLE_CELL_CHARS {
        return trimmed.to_owned();
    }
    let mut out: String = trimmed
        .chars()
        .take(MAX_QUERY_TABLE_CELL_CHARS.saturating_sub(3))
        .collect();
    out.push_str("...");
    out
}

/// Projects and sorts query rows according to `config`, capped at [`MAX_QUERY_TABLE_ROWS`].
pub fn project_query_table(
    rows: &[srx_proto::GraphQueryRow],
    config: &QueryTableConfig,
) -> QueryTableProjection {
    let columns: Vec<QueryTableColumn> = if config.columns.is_empty() {
        QueryTableColumn::default_columns()
    } else {
        config
            .columns
            .iter()
            .copied()
            .take(MAX_QUERY_TABLE_COLUMNS)
            .collect()
    };
    let headers: Vec<String> = columns.iter().map(|c| c.header().to_owned()).collect();
    let mut ordered: Vec<&srx_proto::GraphQueryRow> =
        rows.iter().take(MAX_QUERY_TABLE_ROWS).collect();
    if let Some(sort_col) = config.sort_by {
        ordered.sort_by(|a, b| {
            let primary = match sort_col {
                QueryTableColumn::Page => a
                    .slug
                    .to_ascii_lowercase()
                    .cmp(&b.slug.to_ascii_lowercase()),
                QueryTableColumn::Task => a
                    .task_state
                    .as_deref()
                    .unwrap_or("ZZZ")
                    .cmp(b.task_state.as_deref().unwrap_or("ZZZ")),
                QueryTableColumn::Priority => a
                    .priority
                    .unwrap_or(u8::MAX)
                    .cmp(&b.priority.unwrap_or(u8::MAX)),
                QueryTableColumn::Due => a
                    .due_ns
                    .unwrap_or(i64::MAX)
                    .cmp(&b.due_ns.unwrap_or(i64::MAX)),
                QueryTableColumn::Block => a
                    .body_redacted
                    .to_ascii_lowercase()
                    .cmp(&b.body_redacted.to_ascii_lowercase()),
                QueryTableColumn::Path => a.rel_path.cmp(&b.rel_path),
                QueryTableColumn::Order => a.ord.cmp(&b.ord),
            };
            let directed = if config.sort_desc {
                primary.reverse()
            } else {
                primary
            };
            directed.then_with(|| a.slug.cmp(&b.slug).then_with(|| a.ord.cmp(&b.ord)))
        });
    }
    let projected_rows = ordered
        .into_iter()
        .map(|row| {
            let cells = columns
                .iter()
                .map(|col| match col {
                    QueryTableColumn::Page => sanitize_table_cell(&row.slug),
                    QueryTableColumn::Task => {
                        sanitize_table_cell(row.task_state.as_deref().unwrap_or("NOTE"))
                    }
                    QueryTableColumn::Priority => format_priority_cell(row.priority).to_owned(),
                    QueryTableColumn::Due => row
                        .due_ns
                        .map(format_epoch_ns_ymd)
                        .unwrap_or_else(|| "-".to_owned()),
                    QueryTableColumn::Block => sanitize_table_cell(&row.body_redacted),
                    QueryTableColumn::Path => sanitize_table_cell(&row.rel_path),
                    QueryTableColumn::Order => row.ord.to_string(),
                })
                .collect();
            QueryTableProjectedRow {
                slug: row.slug.clone(),
                rel_path: row.rel_path.clone(),
                ord: row.ord,
                cells,
            }
        })
        .collect();
    QueryTableProjection {
        columns,
        headers,
        rows: projected_rows,
    }
}

/// Formats a [`QueryTableProjection`] as a pipe-escaped GitHub-Flavored Markdown table.
pub fn format_query_table_markdown(proj: &QueryTableProjection) -> String {
    if proj.rows.is_empty() {
        return "No matching rows.\n".to_owned();
    }
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(&proj.headers.join(" | "));
    out.push_str(" |\n| ");
    out.push_str(
        &proj
            .headers
            .iter()
            .map(|_| "---")
            .collect::<Vec<_>>()
            .join(" | "),
    );
    out.push_str(" |\n");
    for row in &proj.rows {
        let escaped: Vec<String> = row.cells.iter().map(|c| c.replace('|', "\\|")).collect();
        out.push_str("| ");
        out.push_str(&escaped.join(" | "));
        out.push_str(" |\n");
    }
    out
}

/// Maximum number of aliases extracted from one page's header properties.
pub const MAX_PAGE_ALIASES: usize = 32;
/// Maximum number of alias mappings held in a vault alias index.
pub const MAX_VAULT_ALIAS_ENTRIES: usize = 512;
/// Maximum number of unlinked alias mentions returned by one scan.
pub const MAX_UNLINKED_ALIAS_HITS: usize = 64;

/// One plain-word unlinked mention of a page's declared `alias::` or `#+ALIAS:` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlinkedAliasMention {
    pub src_rel_path: String,
    pub block_idx: usize,
    pub alias: String,
    pub snippet: String,
}

/// Extracts deduplicated, safe `alias::`, `aliases::`, or `#+ALIAS:` values from page properties.
pub fn extract_page_aliases(tree: &BlockTree) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for prop in &tree.page_properties {
        let key = prop.key.trim().to_ascii_lowercase();
        if key != "alias" && key != "aliases" {
            continue;
        }
        for raw in prop.value.split(',') {
            if out.len() >= MAX_PAGE_ALIASES {
                return out;
            }
            let alias = raw.trim();
            if alias.is_empty()
                || alias.len() > 120
                || alias.chars().any(srx_proto::is_invisible_or_control)
                || alias.contains('[')
                || alias.contains(']')
            {
                continue;
            }
            if !out
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(alias))
            {
                out.push(alias.to_owned());
            }
        }
    }
    out
}

/// Builds a deterministic lowercase-alias -> canonical-`rel_path` index across vault notes.
pub fn build_vault_alias_index(
    vault_notes: &std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    let mut index = std::collections::BTreeMap::new();
    for (rel_path, text) in vault_notes.iter().take(MAX_VAULT_ALIAS_ENTRIES) {
        if text.len() > MAX_OUTLINER_BYTES {
            continue;
        }
        let tree = parse_outliner(rel_path, true, text);
        for alias in extract_page_aliases(&tree) {
            if index.len() >= MAX_VAULT_ALIAS_ENTRIES {
                return index;
            }
            index
                .entry(alias.to_ascii_lowercase())
                .or_insert_with(|| rel_path.clone());
        }
    }
    index
}

/// Resolves a slug or alias against `vault_notes`, returning `(rel_path, resolved_via_alias)`.
///
/// Exact canonical slug matches always take priority over alias matches.
pub fn resolve_page_or_alias(
    slug_or_alias: &str,
    vault_notes: &std::collections::BTreeMap<String, String>,
) -> Option<(String, bool)> {
    let needle = slug_or_alias.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    for rel_path in vault_notes.keys().take(MAX_VAULT_ALIAS_ENTRIES) {
        if slug_keys_for_rel_path(rel_path)
            .iter()
            .any(|k| k == &needle)
        {
            return Some((rel_path.clone(), false));
        }
    }
    let aliases = build_vault_alias_index(vault_notes);
    aliases.get(&needle).cloned().map(|rel| (rel, true))
}

/// Scans vault notes for plain-word unlinked mentions of `aliases`, skipping code, links, and secrets.
pub fn find_unlinked_alias_mentions<F>(
    vault_notes: &std::collections::BTreeMap<String, String>,
    canonical_rel_path: &str,
    aliases: &[String],
    is_secret: F,
) -> Vec<UnlinkedAliasMention>
where
    F: Fn(&str) -> bool,
{
    if aliases.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for (rel_path, text) in vault_notes.iter().take(MAX_VAULT_ALIAS_ENTRIES) {
        if hits.len() >= MAX_UNLINKED_ALIAS_HITS {
            break;
        }
        if rel_path == canonical_rel_path || text.len() > MAX_OUTLINER_BYTES || is_secret(text) {
            continue;
        }
        let tree = parse_outliner(rel_path, true, text);
        for (block_idx, block) in tree.blocks.iter().enumerate() {
            if hits.len() >= MAX_UNLINKED_ALIAS_HITS {
                break;
            }
            for alias in aliases {
                if hits.len() >= MAX_UNLINKED_ALIAS_HITS {
                    break;
                }
                if link_unlinked_mention_in_block_edit(text, &tree, block_idx, alias).is_some() {
                    let s = (block.content_range.start.0 as usize).min(text.len());
                    let e = (block.content_range.end.0 as usize).min(text.len());
                    let snippet = sanitize_table_cell(text.get(s..e).unwrap_or(""));
                    hits.push(UnlinkedAliasMention {
                        src_rel_path: rel_path.clone(),
                        block_idx,
                        alias: alias.clone(),
                        snippet,
                    });
                }
            }
        }
    }
    hits
}

/// Maximum number of segments allowed in a Logseq namespace hierarchy path.
pub const MAX_NAMESPACE_DEPTH: usize = 16;
/// Maximum number of page nodes returned in a namespace hierarchy listing.
pub const MAX_NAMESPACE_NODES: usize = 512;

/// One clickable breadcrumb segment in a Logseq namespace path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceCrumb {
    pub label: String,
    pub full_slug: String,
}

/// One descendant page node inside a [`NamespaceHierarchy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceNode {
    pub slug: String,
    pub rel_path: String,
    pub leaf: String,
    pub depth: usize,
    pub direct_child: bool,
}

/// Namespace breadcrumb trail and sorted descendant hierarchy for a page or prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamespaceHierarchy {
    pub prefix: String,
    pub breadcrumbs: Vec<NamespaceCrumb>,
    pub children: Vec<NamespaceNode>,
}

/// Extracts a normalized namespace page slug from a vault-relative `.md`/`.org` page path.
///
/// Rejects journals, traversal, backslashes, hidden segments, control/invisible characters,
/// and paths deeper than [`MAX_NAMESPACE_DEPTH`].
pub fn namespace_slug_from_rel_path(rel_path: &str) -> Option<String> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(srx_proto::is_invisible_or_control)
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
    {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || p.starts_with('.') || *p == "..")
    {
        return None;
    }
    if parts
        .first()
        .is_some_and(|p| p.eq_ignore_ascii_case("journals"))
    {
        return None;
    }
    let without_ext = trimmed
        .strip_suffix(".md")
        .or_else(|| trimmed.strip_suffix(".org"))?;
    let body = match without_ext.split_once('/') {
        Some((_dir, rest)) => rest,
        None => without_ext,
    };
    let norm = normalize_page_slug(&body.replace("___", "/")).ok()?;
    let depth = norm.split('/').count();
    if depth == 0 || depth > MAX_NAMESPACE_DEPTH {
        return None;
    }
    Some(norm)
}

/// Builds cumulative breadcrumb segments for a Logseq namespace slug.
pub fn namespace_breadcrumbs(slug: &str) -> Vec<NamespaceCrumb> {
    let Ok(norm) = normalize_page_slug(slug) else {
        return Vec::new();
    };
    let mut crumbs = Vec::new();
    let mut acc = String::new();
    for seg in norm.split('/').take(MAX_NAMESPACE_DEPTH) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        crumbs.push(NamespaceCrumb {
            label: seg.to_owned(),
            full_slug: acc.clone(),
        });
    }
    crumbs
}

/// Returns the immediate parent namespace slug, or `None` for a root-level page.
pub fn parent_namespace_slug(slug: &str) -> Option<String> {
    let norm = normalize_page_slug(slug).ok()?;
    norm.rsplit_once('/').map(|(parent, _)| parent.to_owned())
}

/// Collects breadcrumbs and sorted descendant nodes for `prefix` across vault-relative paths.
pub fn collect_namespace_hierarchy<I, S>(prefix: &str, rel_paths: I) -> NamespaceHierarchy
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_prefix = prefix.trim();
    let (norm_prefix, breadcrumbs, match_prefix) = if raw_prefix.is_empty() {
        (String::new(), Vec::new(), None)
    } else {
        let Ok(norm) = normalize_page_slug(raw_prefix) else {
            return NamespaceHierarchy::default();
        };
        let crumbs = namespace_breadcrumbs(&norm);
        let match_p = format!("{norm}/");
        (norm, crumbs, Some(match_p))
    };
    let mut map: std::collections::BTreeMap<String, NamespaceNode> =
        std::collections::BTreeMap::new();
    for item in rel_paths {
        if map.len() >= MAX_NAMESPACE_NODES {
            break;
        }
        let rel = item.as_ref();
        let Some(slug) = namespace_slug_from_rel_path(rel) else {
            continue;
        };
        let depth = match &match_prefix {
            Some(mp) => {
                let Some(tail) = slug.strip_prefix(mp.as_str()) else {
                    continue;
                };
                if tail.is_empty() {
                    continue;
                }
                tail.matches('/').count()
            }
            None => slug.matches('/').count(),
        };
        let leaf = slug.rsplit('/').next().unwrap_or(&slug).to_owned();
        map.entry(slug.clone()).or_insert_with(|| NamespaceNode {
            slug,
            rel_path: rel.to_owned(),
            leaf,
            depth,
            direct_child: depth == 0,
        });
    }
    NamespaceHierarchy {
        prefix: norm_prefix,
        breadcrumbs,
        children: map.into_values().collect(),
    }
}

/// Renders a [`NamespaceHierarchy`]'s children as an indented plain-text tree.
pub fn format_namespace_tree(hierarchy: &NamespaceHierarchy) -> String {
    let mut lines = Vec::with_capacity(hierarchy.children.len());
    for node in &hierarchy.children {
        let indent = "  ".repeat(node.depth.min(MAX_NAMESPACE_DEPTH));
        lines.push(format!("{indent}- {} ({})", node.slug, node.rel_path));
    }
    lines.join("\n")
}

/// Splits a focused bullet or Org headline body at `split_body_byte` into two siblings.
///
/// The lines after the body (properties or an Org drawer) stay with the first sibling, so the
/// block keeps its `id::`.
pub fn split_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    split_body_byte: usize,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    let body_start = block.content_range.start.0 as usize;
    let body_end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(body_start..body_end)?;
    let split = split_body_byte.min(body.len());
    if !body.is_char_boundary(split) {
        return None;
    }
    let tail = &body[split..];
    let block_end = (block.byte_range.end.0 as usize).min(text.len());
    let attached = text
        .get(body_end..block_end)?
        .trim_end_matches(['\r', '\n']);
    let replacement = match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let indent = "  ".repeat(usize::from(block.depth));
            format!("{attached}\n{indent}- {tail}")
        }
        DocumentGrammar::OrgOutliner => {
            let stars = "*".repeat((usize::from(block.depth) + 1).clamp(1, 16));
            format!("{attached}\n{stars} {tail}")
        }
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset((body_start + split) as u64)
            ..ByteOffset((body_end + attached.len()) as u64),
        replacement,
    })
}

/// Merges `block_idx`'s first-line body into the end of the preceding block and removes the marker.
///
/// The lines after the preceding body (properties or an Org drawer) stay. They win over a
/// property with the same key in `block_idx`.
pub fn merge_with_previous_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) || block_idx == 0
    {
        return None;
    }
    let prev = tree.blocks.get(block_idx - 1)?;
    let cur = tree.blocks.get(block_idx)?;
    let prev_body_end = (prev.content_range.end.0 as usize).min(text.len());
    let prev_byte_end = (prev.byte_range.end.0 as usize).min(text.len());
    let cur_body_start = cur.content_range.start.0 as usize;
    let cur_body_end = (cur.content_range.end.0 as usize).min(text.len());
    let cur_byte_end = (cur.byte_range.end.0 as usize).min(text.len());
    let cur_body = text.get(cur_body_start..cur_body_end)?;
    if cur_body_end >= prev_body_end && cur_byte_end >= cur_body_end {
        let trailing = &text[cur_body_end..cur_byte_end];
        let keep_nl = trailing
            .strip_prefix("\r\n")
            .or_else(|| trailing.strip_prefix('\n'))
            .unwrap_or(trailing);
        let mut replacement = String::from(cur_body);
        let prev_tail = text.get(prev_body_end..prev_byte_end)?;
        replacement.push_str(prev_tail.trim_end_matches(['\r', '\n']));
        if !keep_nl.is_empty() {
            for line in keep_nl.trim_end_matches('\n').split('\n') {
                let repeated = parse_property_line(line.trim())
                    .is_some_and(|new| prev.properties.iter().any(|old| old.key == new.key));
                if !repeated {
                    replacement.push('\n');
                    replacement.push_str(line);
                }
            }
        }
        let end_trim =
            usize::from(text.as_bytes().get(cur_byte_end.saturating_sub(1)) == Some(&b'\n'));
        return Some(TextEdit {
            range: ByteOffset(prev_body_end as u64)
                ..ByteOffset(cur_byte_end.saturating_sub(end_trim) as u64),
            replacement,
        });
    }
    None
}

/// Deletes a block and all its descendant blocks cleanly.
pub fn delete_subtree_edit(tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let (start, end) = subtree_byte_range(tree, block_idx)?;
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(end as u64),
        replacement: String::new(),
    })
}

/// Cycles a block's leading task marker (`TODO -> DOING -> DONE -> TODO`).
pub fn toggle_task_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let marker = block.task_state?;
    let start = block.content_range.start.0 as usize;
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    let (_, len) = TaskMarker::parse_leading(body)?;
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset((start + len) as u64),
        replacement: marker.next_cycle().as_keyword().to_owned(),
    })
}

/// Returns block indices declaring `collapsed:: true` in their block properties.
pub fn initial_collapsed_indices(tree: &BlockTree) -> std::collections::BTreeSet<usize> {
    let mut out = std::collections::BTreeSet::new();
    for (idx, block) in tree.blocks.iter().enumerate() {
        if block.properties.iter().any(|p| {
            p.key.eq_ignore_ascii_case("collapsed") && p.value.trim().eq_ignore_ascii_case("true")
        }) {
            out.insert(idx);
        }
    }
    out
}

/// Maps block-keyed view indices (folds, zoom) across one `TextEdit` reparse.
///
/// A block before the edit keeps its index. A block after the edit shifts by the
/// net byte change. A block inside the replaced span maps by its rank among the
/// blocks in that span, and drops when the new span holds fewer blocks. A caller
/// that reorders blocks (a subtree move) must map the indices itself instead.
pub fn remap_block_indices_after_edit(
    old_tree: &BlockTree,
    indices: &std::collections::BTreeSet<usize>,
    edit: &TextEdit,
    new_tree: &BlockTree,
) -> std::collections::BTreeSet<usize> {
    indices
        .iter()
        .filter_map(|&idx| remap_block_index_after_edit(old_tree, idx, edit, new_tree))
        .collect()
}

/// Maps one block index across a single `TextEdit` reparse.
///
/// Returns the new index, or `None` when the edit removed the block.
pub fn remap_block_index_after_edit(
    old_tree: &BlockTree,
    old_idx: usize,
    edit: &TextEdit,
    new_tree: &BlockTree,
) -> Option<usize> {
    let block = old_tree.blocks.get(old_idx)?;
    let old_start = block.byte_range.start.0 as usize;
    let edit_start = edit.range.start.0 as usize;
    let edit_end = edit.range.end.0 as usize;
    if edit_end < edit_start {
        return None;
    }
    let removed = edit_end - edit_start;
    let inserted = edit.replacement.len();

    if old_start < edit_start {
        return new_block_at_start(new_tree, old_start);
    }
    if removed == 0 && old_start == edit_start {
        // A pure insertion at the block start. The old first byte moves to `shifted`.
        // Map to the last new block that starts inside the inserted span and still
        // covers that byte. A merge into an earlier block leaves no such block.
        let shifted = old_start + inserted;
        return new_tree
            .blocks
            .iter()
            .enumerate()
            .rfind(|(_, b)| {
                let s = b.byte_range.start.0 as usize;
                (edit_start..=shifted).contains(&s) && shifted < b.byte_range.end.0 as usize
            })
            .map(|(i, _)| i);
    }
    if old_start >= edit_end {
        return new_block_at_start(new_tree, old_start - removed + inserted);
    }

    // The block start sits inside the replaced span. The edit kept the order of the
    // blocks it rewrote, so map the block by its rank in the span. A shorter new
    // span drops the block.
    let span = |tree: &BlockTree, span_end: usize| -> Vec<usize> {
        (0..tree.blocks.len())
            .filter(|&idx| {
                (edit_start..span_end).contains(&(tree.blocks[idx].byte_range.start.0 as usize))
            })
            .collect()
    };
    let old_span = span(old_tree, edit_end);
    let new_span = span(new_tree, edit_start + inserted);
    let rank = old_span.iter().position(|&idx| idx == old_idx)?;
    new_span.get(rank).copied()
}

fn new_block_at_start(tree: &BlockTree, start: usize) -> Option<usize> {
    tree.blocks
        .iter()
        .position(|block| block.byte_range.start.0 as usize == start)
}

fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 30,
    }
}

fn ymd_to_civil_days(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_days_to_ymd(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + i64::from(m <= 2)) as i32, m as u32, d as u32)
}

fn weekday_abbrev_from_ymd(y: i32, m: u32, d: u32) -> &'static str {
    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days = ymd_to_civil_days(y, m, d);
    let idx = (days + 3).rem_euclid(7) as usize;
    NAMES[idx]
}

fn advance_ymd(y: i32, m: u32, d: u32, count: u32, unit: char) -> Option<(i32, u32, u32)> {
    match unit.to_ascii_lowercase() {
        'd' => Some(civil_days_to_ymd(
            ymd_to_civil_days(y, m, d).checked_add(i64::from(count))?,
        )),
        'w' => Some(civil_days_to_ymd(
            ymd_to_civil_days(y, m, d).checked_add(i64::from(count).checked_mul(7)?)?,
        )),
        'm' => {
            let total_m = (i64::from(y) * 12) + i64::from(m.saturating_sub(1)) + i64::from(count);
            let ny = i32::try_from(total_m.div_euclid(12)).ok()?;
            let nm = (total_m.rem_euclid(12) as u32) + 1;
            let nd = d.min(days_in_month(ny, nm));
            Some((ny, nm, nd))
        }
        'y' => {
            let ny = y.checked_add(i32::try_from(count).ok()?)?;
            let nd = d.min(days_in_month(ny, m));
            Some((ny, m, nd))
        }
        _ => None,
    }
}

fn parse_repeater_token(tok: &str) -> Option<(u32, char)> {
    let rest = tok
        .strip_prefix("++")
        .or_else(|| tok.strip_prefix(".+"))
        .or_else(|| tok.strip_prefix('+'))?;
    if rest.len() < 2 {
        return None;
    }
    let unit = rest.chars().last()?;
    if !matches!(unit.to_ascii_lowercase(), 'd' | 'w' | 'm' | 'y') {
        return None;
    }
    let num_str = &rest[..rest.len() - unit.len_utf8()];
    let count = num_str.parse::<u32>().ok()?;
    if !(1..=3650).contains(&count) {
        return None;
    }
    Some((count, unit))
}

/// Advances every repeating timestamp (`+`, `++`, `.+`) inside a task block slice.
///
/// Reads the stored date in each `<YYYY-MM-DD ... +Nunit>` timestamp and steps it
/// by one period. Updates the weekday abbreviation. Returns the new slice, or
/// `None` when the slice holds no valid repeating timestamp. The rule reads the
/// stored date only; it never reads "today".
pub fn advance_repeater_timestamps(block_slice: &str) -> Option<String> {
    let mut out = String::with_capacity(block_slice.len());
    let mut rest = block_slice;
    let mut changed = false;
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else {
            out.push_str(&rest[open..]);
            return changed.then_some(out);
        };
        let inside = &after[..close];
        let mut updated = None;
        if inside.len() >= 10 {
            let b = inside.as_bytes();
            if b[4] == b'-'
                && b[7] == b'-'
                && b[0..4].iter().all(u8::is_ascii_digit)
                && b[5..7].iter().all(u8::is_ascii_digit)
                && b[8..10].iter().all(u8::is_ascii_digit)
                && let (Ok(y), Ok(m), Ok(d)) = (
                    inside[0..4].parse::<i32>(),
                    inside[5..7].parse::<u32>(),
                    inside[8..10].parse::<u32>(),
                )
                && (1..=12).contains(&m)
                && (1..=31).contains(&d)
            {
                let tokens: Vec<&str> = inside.split_whitespace().collect();
                if let Some((count, unit)) =
                    tokens.iter().skip(1).find_map(|t| parse_repeater_token(t))
                    && let Some((ny, nm, nd)) = advance_ymd(y, m, d, count, unit)
                {
                    let new_dow = weekday_abbrev_from_ymd(ny, nm, nd);
                    let mut parts = Vec::with_capacity(tokens.len());
                    parts.push(format!("{ny:04}-{nm:02}-{nd:02}"));
                    for tok in tokens.iter().skip(1) {
                        if matches!(*tok, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun") {
                            parts.push(new_dow.to_owned());
                        } else {
                            parts.push((*tok).to_owned());
                        }
                    }
                    updated = Some(format!("<{}>", parts.join(" ")));
                }
            }
        }
        if let Some(new_ts) = updated {
            out.push_str(&new_ts);
            changed = true;
        } else {
            out.push('<');
            out.push_str(inside);
            out.push('>');
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// Adds or cycles a task keyword honoring `preferred_workflow` (`LATER`/`NOW` vs `TODO`/`DOING`).
///
/// When completing a task containing a repeating timestamp (`+1d`, `.+1w`, `++1m`, `+1y`),
/// advances the timestamp and resets the marker to `TODO` (or `LATER`).
pub fn toggle_task_with_workflow_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    prefer_later_now: bool,
) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.content_range.start.0 as usize;
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    if let Some((marker, len)) = TaskMarker::parse_leading(body) {
        let next = if prefer_later_now {
            match marker {
                TaskMarker::Later => TaskMarker::Now,
                TaskMarker::Now => TaskMarker::Done,
                TaskMarker::Done => TaskMarker::Later,
                other => other.next_cycle(),
            }
        } else {
            marker.next_cycle()
        };
        if next == TaskMarker::Done {
            let block_start = block.byte_range.start.0 as usize;
            let block_end = (block.byte_range.end.0 as usize).min(text.len());
            if let Some(full_block) = text.get(block_start..block_end)
                && let Some(mut advanced) = advance_repeater_timestamps(full_block)
            {
                let rel = start.saturating_sub(block_start);
                if rel + len <= advanced.len()
                    && advanced.is_char_boundary(rel)
                    && advanced.is_char_boundary(rel + len)
                {
                    let reset_kw = if prefer_later_now { "LATER" } else { "TODO" };
                    advanced.replace_range(rel..rel + len, reset_kw);
                    return Some(TextEdit {
                        range: ByteOffset(block_start as u64)..ByteOffset(block_end as u64),
                        replacement: advanced,
                    });
                }
            }
        }
        return Some(TextEdit {
            range: ByteOffset(start as u64)..ByteOffset((start + len) as u64),
            replacement: next.as_keyword().to_owned(),
        });
    }
    let prefix = if prefer_later_now { "LATER " } else { "TODO " };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(start as u64),
        replacement: prefix.to_owned(),
    })
}

/// Cycles block priority (`None -> [#A] -> [#B] -> [#C] -> None`).
pub fn cycle_priority_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.content_range.start.0 as usize;
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    let task_offset = match TaskMarker::parse_leading(body) {
        Some((_, len)) => {
            let ws = body[len..].len() - body[len..].trim_start().len();
            len + ws
        }
        None => 0,
    };
    let rest = &body[task_offset..];
    let prio_pos = start + task_offset;
    for (cur, next) in [
        ("[#A] ", "[#B] "),
        ("[#B] ", "[#C] "),
        ("[#C] ", ""),
        ("[#A]", "[#B]"),
        ("[#B]", "[#C]"),
        ("[#C]", ""),
    ] {
        if rest.starts_with(cur) {
            return Some(TextEdit {
                range: ByteOffset(prio_pos as u64)..ByteOffset((prio_pos + cur.len()) as u64),
                replacement: next.to_owned(),
            });
        }
    }
    Some(TextEdit {
        range: ByteOffset(prio_pos as u64)..ByteOffset(prio_pos as u64),
        replacement: "[#A] ".to_owned(),
    })
}

/// Toggles persistent `collapsed:: true` (Markdown) or `:collapsed: true` (Org) on `block_idx`.
pub fn toggle_collapsed_property_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
) -> Option<TextEdit> {
    if tree.grammar == DocumentGrammar::ProseSections {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    let slice = text.get(start..end)?;
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }

    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let mut off = 0usize;
            for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
                let line_end = off + raw_line.len();
                if line_idx > 0 {
                    let (body, nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                        (s, "\r\n")
                    } else if let Some(s) = raw_line.strip_suffix('\n') {
                        (s, "\n")
                    } else {
                        (raw_line, "")
                    };
                    let trimmed = body.trim();
                    if let Some(prop) = parse_property_line(trimmed)
                        && prop.key.eq_ignore_ascii_case("collapsed")
                    {
                        if prop.value.trim().eq_ignore_ascii_case("true") {
                            return Some(TextEdit {
                                range: ByteOffset((start + off) as u64)
                                    ..ByteOffset((start + line_end) as u64),
                                replacement: String::new(),
                            });
                        }
                        let ws_len = body.len() - body.trim_start().len();
                        let ws = &body[..ws_len];
                        return Some(TextEdit {
                            range: ByteOffset((start + off) as u64)
                                ..ByteOffset((start + line_end) as u64),
                            replacement: format!("{ws}collapsed:: true{nl}"),
                        });
                    }
                }
                off = line_end;
            }
            let indent = "  ".repeat(usize::from(block.depth) + 1);
            let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
            let mut replacement = String::new();
            if needs_nl {
                replacement.push('\n');
            }
            replacement.push_str(&indent);
            replacement.push_str("collapsed:: true\n");
            Some(TextEdit {
                range: ByteOffset(end as u64)..ByteOffset(end as u64),
                replacement,
            })
        }
        DocumentGrammar::OrgOutliner => {
            let mut off = 0usize;
            let mut in_props = false;
            let mut end_drawer_off: Option<(usize, String)> = None;
            for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
                let line_end = off + raw_line.len();
                if line_idx > 0 {
                    let (body, nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                        (s, "\r\n")
                    } else if let Some(s) = raw_line.strip_suffix('\n') {
                        (s, "\n")
                    } else {
                        (raw_line, "")
                    };
                    let trimmed = body.trim();
                    if !in_props && trimmed.eq_ignore_ascii_case(":PROPERTIES:") {
                        in_props = true;
                    } else if in_props && trimmed.eq_ignore_ascii_case(":END:") {
                        let ws_len = body.len() - body.trim_start().len();
                        end_drawer_off = Some((off, body[..ws_len].to_owned()));
                        break;
                    } else if in_props && trimmed.len() >= 11 {
                        let (head, rest) = trimmed.split_at(11);
                        if head.eq_ignore_ascii_case(":collapsed:") {
                            if rest.trim().eq_ignore_ascii_case("true") {
                                return Some(TextEdit {
                                    range: ByteOffset((start + off) as u64)
                                        ..ByteOffset((start + line_end) as u64),
                                    replacement: String::new(),
                                });
                            }
                            let ws_len = body.len() - body.trim_start().len();
                            let ws = &body[..ws_len];
                            return Some(TextEdit {
                                range: ByteOffset((start + off) as u64)
                                    ..ByteOffset((start + line_end) as u64),
                                replacement: format!("{ws}:collapsed: true{nl}"),
                            });
                        }
                    }
                }
                off = line_end;
            }
            if let Some((drawer_end_off, ws)) = end_drawer_off {
                let pos = start + drawer_end_off;
                return Some(TextEdit {
                    range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
                    replacement: format!("{ws}:collapsed: true\n"),
                });
            }
            let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
            let mut replacement = String::new();
            if needs_nl {
                replacement.push('\n');
            }
            replacement.push_str(":PROPERTIES:\n:collapsed: true\n:END:\n");
            Some(TextEdit {
                range: ByteOffset(end as u64)..ByteOffset(end as u64),
                replacement,
            })
        }
        DocumentGrammar::ProseSections => None,
    }
}

/// Generates a deterministic lowercase RFC 4122 v4-shaped UUID from path, block index, and salt.
#[must_use]
pub fn generate_deterministic_block_uuid(rel_path: &str, block_idx: usize, salt_ns: u64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(rel_path.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&(block_idx as u64).to_le_bytes());
    hasher.update(&salt_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest.as_bytes()[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Summary of `:LOGBOOK:` `CLOCK:` entries attached to an outliner block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogbookSummary {
    pub total_seconds: u64,
    pub active_clock_start: Option<String>,
    pub completed_entries: usize,
}

/// Formats elapsed seconds as `HH:MM:SS`.
#[must_use]
pub fn format_logbook_duration(total_seconds: u64) -> String {
    let hours = total_seconds / 3600;
    let mins = (total_seconds % 3600) / 60;
    let secs = total_seconds % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let m = i64::from(month);
    let y = year - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y.saturating_sub(399) } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

fn format_clock_timestamp(unix_secs: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u64;
    let (year, month, day) = civil_ymd_from_unix_days_tpl(days);
    let dow_idx = (days.saturating_add(3).rem_euclid(7)) as usize;
    let dow = WEEKDAYS.get(dow_idx).copied().unwrap_or("Thu");
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {dow} {hh:02}:{mm:02}:{ss:02}")
}

fn parse_clock_timestamp_secs(s: &str) -> Option<i64> {
    let mut parts = s.split_whitespace();
    let date_part = parts.next()?;
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: u32 = d_it.next()?.parse().ok()?;
    let day: u32 = d_it.next()?.parse().ok()?;
    let mut time_part = parts.next()?;
    if !time_part.contains(':') {
        time_part = parts.next()?;
    }
    let mut t_it = time_part.split(':');
    let hh: i64 = t_it.next()?.parse().ok()?;
    let mm: i64 = t_it.next()?.parse().ok()?;
    let ss: i64 = t_it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    if !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn parse_hms_duration(s: &str) -> Option<u64> {
    let mut parts = s.trim().split(':');
    let a: u64 = parts.next()?.parse().ok()?;
    let b: u64 = parts.next()?.parse().ok()?;
    if let Some(c_str) = parts.next() {
        let c: u64 = c_str.parse().ok()?;
        Some(
            a.saturating_mul(3600)
                .saturating_add(b.saturating_mul(60))
                .saturating_add(c),
        )
    } else {
        Some(a.saturating_mul(3600).saturating_add(b.saturating_mul(60)))
    }
}

/// Parses `:LOGBOOK:` `CLOCK:` entries attached directly to `block`.
#[must_use]
pub fn parse_block_logbook(text: &str, block: &OutlinerBlock) -> LogbookSummary {
    let mut summary = LogbookSummary::default();
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return summary;
    }
    let Some(slice) = text.get(start..end) else {
        return summary;
    };
    let mut in_logbook = false;
    for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
        if line_idx == 0 {
            continue;
        }
        let trimmed = raw_line.trim_end_matches(&['\r', '\n'][..]).trim();
        if !in_logbook {
            if trimmed.eq_ignore_ascii_case(":LOGBOOK:") {
                in_logbook = true;
            }
            continue;
        }
        if trimmed.eq_ignore_ascii_case(":END:") {
            in_logbook = false;
            continue;
        }
        let Some(rest) = trimmed
            .strip_prefix("CLOCK:")
            .or_else(|| trimmed.strip_prefix("clock:"))
        else {
            continue;
        };
        let rest = rest.trim();
        if let Some((start_part, after_dash)) = rest.split_once("--[") {
            let start_ts = start_part
                .trim()
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'));
            let (end_ts, dur_secs) =
                if let Some((end_part, dur_part)) = after_dash.split_once("]=>") {
                    (Some(end_part.trim()), parse_hms_duration(dur_part))
                } else if let Some((end_part, dur_part)) = after_dash.split_once("] =>") {
                    (Some(end_part.trim()), parse_hms_duration(dur_part))
                } else {
                    (after_dash.strip_suffix(']').map(str::trim), None)
                };
            let secs = dur_secs.or_else(|| {
                let s = parse_clock_timestamp_secs(start_ts?)?;
                let e = parse_clock_timestamp_secs(end_ts?)?;
                Some(e.saturating_sub(s).max(0) as u64)
            });
            summary.total_seconds = summary.total_seconds.saturating_add(secs.unwrap_or(0));
            summary.completed_entries = summary.completed_entries.saturating_add(1);
        } else if let Some(inner) = rest.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            summary.active_clock_start = Some(inner.trim().to_owned());
        }
    }
    summary
}

/// Starts or stops a `:LOGBOOK:` `CLOCK:` entry on `block_idx`.
pub fn toggle_block_clock_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    now_unix_secs: i64,
) -> Option<TextEdit> {
    if tree.grammar == DocumentGrammar::ProseSections {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }
    let slice = text.get(start..end)?;
    let now_ts = format_clock_timestamp(now_unix_secs);

    let mut off = 0usize;
    let mut in_logbook = false;
    let mut first_drawer_insert: Option<(usize, String)> = None;
    for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
        let line_end = off + raw_line.len();
        if line_idx > 0 {
            let (body, nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                (s, "\r\n")
            } else if let Some(s) = raw_line.strip_suffix('\n') {
                (s, "\n")
            } else {
                (raw_line, "")
            };
            let trimmed = body.trim();
            let ws_len = body.len() - body.trim_start().len();
            let ws = &body[..ws_len];
            if !in_logbook && trimmed.eq_ignore_ascii_case(":LOGBOOK:") {
                in_logbook = true;
                if first_drawer_insert.is_none() && !nl.is_empty() {
                    first_drawer_insert = Some((line_end, ws.to_owned()));
                }
            } else if in_logbook && trimmed.eq_ignore_ascii_case(":END:") {
                in_logbook = false;
            } else if in_logbook
                && let Some(rest) = trimmed
                    .strip_prefix("CLOCK:")
                    .or_else(|| trimmed.strip_prefix("clock:"))
            {
                let rest = rest.trim();
                if !rest.contains("--[")
                    && let Some(start_ts) = rest.strip_prefix('[').and_then(|v| v.strip_suffix(']'))
                {
                    let start_ts = start_ts.trim();
                    let elapsed = parse_clock_timestamp_secs(start_ts)
                        .map_or(0, |s| now_unix_secs.saturating_sub(s).max(0) as u64);
                    let dur = format_logbook_duration(elapsed);
                    let out_nl = if nl.is_empty() { "\n" } else { nl };
                    return Some(TextEdit {
                        range: ByteOffset((start + off) as u64)
                            ..ByteOffset((start + line_end) as u64),
                        replacement: format!(
                            "{ws}CLOCK: [{start_ts}]--[{now_ts}] => {dur}{out_nl}"
                        ),
                    });
                }
            }
        }
        off = line_end;
    }

    if let Some((ins_off, ws)) = first_drawer_insert {
        let pos = start + ins_off;
        return Some(TextEdit {
            range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
            replacement: format!("{ws}CLOCK: [{now_ts}]\n"),
        });
    }

    let indent = match tree.grammar {
        DocumentGrammar::BulletOutliner => "  ".repeat(usize::from(block.depth) + 1),
        DocumentGrammar::OrgOutliner => String::new(),
        DocumentGrammar::ProseSections => return None,
    };
    let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
    let mut replacement = String::new();
    if needs_nl {
        replacement.push('\n');
    }
    replacement.push_str(&indent);
    replacement.push_str(":LOGBOOK:\n");
    replacement.push_str(&indent);
    replacement.push_str("CLOCK: [");
    replacement.push_str(&now_ts);
    replacement.push_str("]\n");
    replacement.push_str(&indent);
    replacement.push_str(":END:\n");
    Some(TextEdit {
        range: ByteOffset(end as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Replaces `[[old_name]]` and `[[old_name][label]]` wikilinks outside code spans/fences.
pub fn rename_page_wikilinks_edit(text: &str, old_name: &str, new_name: &str) -> Option<TextEdit> {
    let old_trimmed = old_name.trim();
    let new_trimmed = new_name.trim();
    if old_trimmed.is_empty()
        || new_trimmed.is_empty()
        || old_trimmed.eq_ignore_ascii_case(new_trimmed)
    {
        return None;
    }

    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut in_fence = false;
    let mut fence_marker: char = '`';

    for raw_line in text.split_inclusive('\n') {
        let trimmed_start = raw_line.trim_start();
        if let Some(first) = trimmed_start.chars().next()
            && (first == '`' || first == '~')
            && trimmed_start.chars().take(3).all(|c| c == first)
            && trimmed_start.chars().take(3).count() == 3
        {
            if !in_fence {
                in_fence = true;
                fence_marker = first;
            } else if first == fence_marker {
                in_fence = false;
            }
            out.push_str(raw_line);
            continue;
        }
        if in_fence {
            out.push_str(raw_line);
            continue;
        }

        let mut i = 0usize;
        let mut in_code = false;
        while i < raw_line.len() {
            let rest = &raw_line[i..];
            if rest.starts_with('`') {
                in_code = !in_code;
                out.push('`');
                i += 1;
                continue;
            }
            if !in_code
                && rest.starts_with("[[")
                && let Some(close_rel) = rest[2..].find("]]")
            {
                let inner = &rest[2..2 + close_rel];
                if let Some((target, label)) = inner.split_once("][")
                    && target.trim().eq_ignore_ascii_case(old_trimmed)
                {
                    out.push_str("[[");
                    out.push_str(new_trimmed);
                    out.push_str("][");
                    out.push_str(label);
                    out.push_str("]]");
                    i += 4 + close_rel;
                    changed = true;
                    continue;
                } else if !inner.contains("][") && inner.trim().eq_ignore_ascii_case(old_trimmed) {
                    out.push_str("[[");
                    out.push_str(new_trimmed);
                    out.push_str("]]");
                    i += 4 + close_rel;
                    changed = true;
                    continue;
                }
            }
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    changed.then_some(TextEdit {
        range: ByteOffset(0)..ByteOffset(text.len() as u64),
        replacement: out,
    })
}

/// Inserts an indented `id:: <uuid_str>` (Markdown) or `:PROPERTIES:` `:ID:` (Org) if missing.
pub fn ensure_block_uuid_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    uuid_str: &str,
) -> Option<TextEdit> {
    let trimmed_uuid = uuid_str.trim();
    if tree.grammar == DocumentGrammar::ProseSections || trimmed_uuid.is_empty() {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    if block.explicit_uuid.is_some() {
        return None;
    }
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let indent = "  ".repeat(usize::from(block.depth) + 1);
            let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
            let mut replacement = String::new();
            if needs_nl {
                replacement.push('\n');
            }
            replacement.push_str(&indent);
            replacement.push_str("id:: ");
            replacement.push_str(trimmed_uuid);
            replacement.push('\n');
            Some(TextEdit {
                range: ByteOffset(end as u64)..ByteOffset(end as u64),
                replacement,
            })
        }
        DocumentGrammar::OrgOutliner => {
            let slice = text.get(start..end)?;
            let mut off = 0usize;
            let mut in_props = false;
            let mut end_drawer_off: Option<(usize, String)> = None;
            for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
                let line_end = off + raw_line.len();
                if line_idx > 0 {
                    let body = raw_line.trim_end_matches(&['\r', '\n'][..]);
                    let trimmed = body.trim();
                    if !in_props && trimmed.eq_ignore_ascii_case(":PROPERTIES:") {
                        in_props = true;
                    } else if in_props && trimmed.eq_ignore_ascii_case(":END:") {
                        let ws_len = body.len() - body.trim_start().len();
                        end_drawer_off = Some((off, body[..ws_len].to_owned()));
                        break;
                    } else if in_props && trimmed.len() >= 4 {
                        let (head, _) = trimmed.split_at(4);
                        if head.eq_ignore_ascii_case(":ID:") {
                            return None;
                        }
                    }
                }
                off = line_end;
            }
            if let Some((drawer_end_off, ws)) = end_drawer_off {
                let pos = start + drawer_end_off;
                return Some(TextEdit {
                    range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
                    replacement: format!("{ws}:ID: {trimmed_uuid}\n"),
                });
            }
            let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
            let mut replacement = String::new();
            if needs_nl {
                replacement.push('\n');
            }
            replacement.push_str(":PROPERTIES:\n:ID: ");
            replacement.push_str(trimmed_uuid);
            replacement.push_str("\n:END:\n");
            Some(TextEdit {
                range: ByteOffset(end as u64)..ByteOffset(end as u64),
                replacement,
            })
        }
        DocumentGrammar::ProseSections => None,
    }
}

/// Logseq/Org block planning timestamp kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanningKind {
    Scheduled,
    Deadline,
}

impl PlanningKind {
    /// Returns the uppercase planning keyword (`SCHEDULED:` or `DEADLINE:`).
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Scheduled => "SCHEDULED:",
            Self::Deadline => "DEADLINE:",
        }
    }
}

fn validate_ymd_with_dow(ymd: &str) -> Option<(i32, u32, u32, &'static str)> {
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut parts = ymd.split('-');
    let year_s = parts.next()?;
    let month_s = parts.next()?;
    let day_s = parts.next()?;
    if parts.next().is_some() || year_s.len() != 4 || month_s.len() != 2 || day_s.len() != 2 {
        return None;
    }
    let year: i64 = year_s.parse().ok()?;
    let month: u32 = month_s.parse().ok()?;
    let day: u32 = day_s.parse().ok()?;
    if !(1970..=2999).contains(&year) {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if civil_ymd_from_unix_days_tpl(days) != (year as i32, month, day) {
        return None;
    }
    let dow_idx = (days.saturating_add(3).rem_euclid(7)) as usize;
    let dow = WEEKDAYS.get(dow_idx).copied().unwrap_or("Thu");
    Some((year as i32, month, day, dow))
}

fn is_valid_repeater(rep: &str) -> bool {
    let digits_and_unit = if let Some(s) = rep.strip_prefix("++") {
        s
    } else if let Some(s) = rep.strip_prefix(".+") {
        s
    } else if let Some(s) = rep.strip_prefix('+') {
        s
    } else {
        return false;
    };
    if digits_and_unit.len() < 2 || digits_and_unit.len() > 4 {
        return false;
    }
    let (num_s, unit) = digits_and_unit.split_at(digits_and_unit.len() - 1);
    if !matches!(unit, "h" | "d" | "w" | "m" | "y") || !num_s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    num_s.parse::<u32>().is_ok_and(|v| v >= 1)
}

fn is_valid_property_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// Sets, updates, or clears `SCHEDULED:` / `DEADLINE:` planning dates on `block_idx`.
pub fn set_block_planning_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    kind: PlanningKind,
    date_ymd: Option<&str>,
    repeater: Option<&str>,
) -> Option<TextEdit> {
    if tree.grammar == DocumentGrammar::ProseSections {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }
    if date_ymd.is_some_and(|s| s.chars().any(srx_proto::is_invisible_or_control))
        || repeater.is_some_and(|s| s.chars().any(srx_proto::is_invisible_or_control))
    {
        return None;
    }
    let slice = text.get(start..end)?;
    let kw = kind.keyword();
    let new_token = match date_ymd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_ymd) => {
            let (y, m, d, dow) = validate_ymd_with_dow(raw_ymd)?;
            let rep = repeater.map(str::trim).filter(|s| !s.is_empty());
            if let Some(r) = rep {
                if !is_valid_repeater(r) {
                    return None;
                }
                Some(format!("{kw} <{y:04}-{m:02}-{d:02} {dow} {r}>"))
            } else {
                Some(format!("{kw} <{y:04}-{m:02}-{d:02} {dow}>"))
            }
        }
        None => None,
    };

    let kw_lower = kw.to_ascii_lowercase();
    let mut off = 0usize;
    for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
        let line_end = off + raw_line.len();
        let line_lower = raw_line.to_ascii_lowercase();
        let mut search_from = 0usize;
        while let Some(delta) = line_lower[search_from..].find(&kw_lower) {
            let rel_kw = search_from + delta;
            search_from = rel_kw + kw.len();
            if rel_kw > 0 && !raw_line.as_bytes()[rel_kw - 1].is_ascii_whitespace() {
                continue;
            }
            let after_kw = &raw_line[rel_kw + kw.len()..];
            let ws_len = after_kw.len() - after_kw.trim_start_matches(' ').len();
            let after_ws = &after_kw[ws_len..];
            if after_ws.starts_with('<')
                && let Some(close_rel) = after_ws.find('>')
            {
                let tok_start = off + rel_kw;
                let tok_end = off + rel_kw + kw.len() + ws_len + close_rel + 1;
                if let Some(token) = new_token {
                    return Some(TextEdit {
                        range: ByteOffset((start + tok_start) as u64)
                            ..ByteOffset((start + tok_end) as u64),
                        replacement: token,
                    });
                }
                let before_on_line = &raw_line[..rel_kw];
                let after_on_line = &raw_line[rel_kw + kw.len() + ws_len + close_rel + 1..];
                if line_idx > 0
                    && before_on_line.trim().is_empty()
                    && after_on_line.trim().is_empty()
                {
                    return Some(TextEdit {
                        range: ByteOffset((start + off) as u64)
                            ..ByteOffset((start + line_end) as u64),
                        replacement: String::new(),
                    });
                }
                let mut del_start = tok_start;
                let mut del_end = tok_end;
                if del_start > off && slice.as_bytes().get(del_start - 1) == Some(&b' ') {
                    del_start -= 1;
                } else if slice.as_bytes().get(del_end) == Some(&b' ') {
                    del_end += 1;
                }
                return Some(TextEdit {
                    range: ByteOffset((start + del_start) as u64)
                        ..ByteOffset((start + del_end) as u64),
                    replacement: String::new(),
                });
            }
        }
        off = line_end;
    }

    let token = new_token?;
    let indent = match tree.grammar {
        DocumentGrammar::BulletOutliner => "  ".repeat(usize::from(block.depth) + 1),
        DocumentGrammar::OrgOutliner => String::new(),
        DocumentGrammar::ProseSections => return None,
    };
    let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
    let mut replacement = String::new();
    if needs_nl {
        replacement.push('\n');
    }
    replacement.push_str(&indent);
    replacement.push_str(&token);
    replacement.push('\n');
    Some(TextEdit {
        range: ByteOffset(end as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Upserts or deletes a block property (`key:: value` in Markdown, `:key: value` in Org drawer).
pub fn set_block_property_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    key: &str,
    value: Option<&str>,
) -> Option<TextEdit> {
    if tree.grammar == DocumentGrammar::ProseSections {
        return None;
    }
    if key.chars().any(srx_proto::is_invisible_or_control)
        || value.is_some_and(|v| v.chars().any(srx_proto::is_invisible_or_control))
    {
        return None;
    }
    let key_trimmed = key.trim();
    if !is_valid_property_key(key_trimmed) {
        return None;
    }
    let clean_val = match value.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => {
            if v.len() > 512 || v.contains('\n') || v.contains('\r') {
                return None;
            }
            Some(v)
        }
        None => None,
    };
    let block = tree.blocks.get(block_idx)?;
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }
    let slice = text.get(start..end)?;

    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let mut off = 0usize;
            for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
                let line_end = off + raw_line.len();
                if line_idx > 0 {
                    let (body, nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                        (s, "\r\n")
                    } else if let Some(s) = raw_line.strip_suffix('\n') {
                        (s, "\n")
                    } else {
                        (raw_line, "")
                    };
                    let trimmed = body.trim();
                    if let Some(prop) = parse_property_line(trimmed)
                        && prop.key.eq_ignore_ascii_case(key_trimmed)
                    {
                        if let Some(val) = clean_val {
                            let ws_len = body.len() - body.trim_start().len();
                            let ws = &body[..ws_len];
                            let out_nl = if nl.is_empty() { "\n" } else { nl };
                            return Some(TextEdit {
                                range: ByteOffset((start + off) as u64)
                                    ..ByteOffset((start + line_end) as u64),
                                replacement: format!("{ws}{key_trimmed}:: {val}{out_nl}"),
                            });
                        }
                        return Some(TextEdit {
                            range: ByteOffset((start + off) as u64)
                                ..ByteOffset((start + line_end) as u64),
                            replacement: String::new(),
                        });
                    }
                }
                off = line_end;
            }
            let val = clean_val?;
            let indent = "  ".repeat(usize::from(block.depth) + 1);
            let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
            let mut replacement = String::new();
            if needs_nl {
                replacement.push('\n');
            }
            replacement.push_str(&indent);
            replacement.push_str(key_trimmed);
            replacement.push_str(":: ");
            replacement.push_str(val);
            replacement.push('\n');
            Some(TextEdit {
                range: ByteOffset(end as u64)..ByteOffset(end as u64),
                replacement,
            })
        }
        DocumentGrammar::OrgOutliner => {
            let prefix = format!(":{key_trimmed}:");
            let mut off = 0usize;
            let mut in_props = false;
            let mut end_drawer_off: Option<(usize, String)> = None;
            for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
                let line_end = off + raw_line.len();
                if line_idx > 0 {
                    let (body, nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                        (s, "\r\n")
                    } else if let Some(s) = raw_line.strip_suffix('\n') {
                        (s, "\n")
                    } else {
                        (raw_line, "")
                    };
                    let trimmed = body.trim();
                    if !in_props && trimmed.eq_ignore_ascii_case(":PROPERTIES:") {
                        in_props = true;
                    } else if in_props && trimmed.eq_ignore_ascii_case(":END:") {
                        let ws_len = body.len() - body.trim_start().len();
                        end_drawer_off = Some((off, body[..ws_len].to_owned()));
                        break;
                    } else if in_props
                        && trimmed
                            .as_bytes()
                            .get(..prefix.len())
                            .is_some_and(|p| p.eq_ignore_ascii_case(prefix.as_bytes()))
                        && matches!(
                            trimmed.as_bytes().get(prefix.len()),
                            None | Some(b' ' | b'\t')
                        )
                    {
                        if let Some(val) = clean_val {
                            let ws_len = body.len() - body.trim_start().len();
                            let ws = &body[..ws_len];
                            let out_nl = if nl.is_empty() { "\n" } else { nl };
                            return Some(TextEdit {
                                range: ByteOffset((start + off) as u64)
                                    ..ByteOffset((start + line_end) as u64),
                                replacement: format!("{ws}:{key_trimmed}: {val}{out_nl}"),
                            });
                        }
                        return Some(TextEdit {
                            range: ByteOffset((start + off) as u64)
                                ..ByteOffset((start + line_end) as u64),
                            replacement: String::new(),
                        });
                    }
                }
                off = line_end;
            }
            let val = clean_val?;
            if let Some((drawer_end_off, ws)) = end_drawer_off {
                let pos = start + drawer_end_off;
                return Some(TextEdit {
                    range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
                    replacement: format!("{ws}:{key_trimmed}: {val}\n"),
                });
            }
            let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
            let mut replacement = String::new();
            if needs_nl {
                replacement.push('\n');
            }
            replacement.push_str(":PROPERTIES:\n:");
            replacement.push_str(key_trimmed);
            replacement.push_str(": ");
            replacement.push_str(val);
            replacement.push_str("\n:END:\n");
            Some(TextEdit {
                range: ByteOffset(end as u64)..ByteOffset(end as u64),
                replacement,
            })
        }
        DocumentGrammar::ProseSections => None,
    }
}

fn format_org_filetags(raw: &str) -> Option<String> {
    let tokens: Vec<&str> = raw
        .split([',', ':', ' ', '\t'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }
    Some(format!(":{}:", tokens.join(":")))
}

/// Upserts, updates, or deletes a page-level property (`key:: value` or Org `#+KEY: value`).
pub fn set_page_property_edit(
    text: &str,
    tree: &BlockTree,
    key: &str,
    value: Option<&str>,
) -> Option<TextEdit> {
    if tree.grammar == DocumentGrammar::ProseSections {
        return None;
    }
    if key.chars().any(srx_proto::is_invisible_or_control)
        || value.is_some_and(|v| v.chars().any(srx_proto::is_invisible_or_control))
    {
        return None;
    }
    let key_trimmed = key.trim();
    if !is_valid_property_key(key_trimmed) {
        return None;
    }
    let clean_val = match value.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => {
            if v.len() > 512 || v.contains('\n') || v.contains('\r') {
                return None;
            }
            Some(v)
        }
        None => None,
    };
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let key_lower = key_trimmed.to_ascii_lowercase();

    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let mut off = 0usize;
            let mut insert_offset = 0usize;
            for raw_line in text.split_inclusive('\n') {
                let line_start = off;
                let line_end = off + raw_line.len();
                let (body, line_nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                    (s, "\r\n")
                } else if let Some(s) = raw_line.strip_suffix('\n') {
                    (s, "\n")
                } else {
                    (raw_line, "")
                };
                let trimmed = body.trim();
                let after_indent = body.trim_start();
                if after_indent.starts_with("- ")
                    || after_indent.starts_with("* ")
                    || after_indent == "-"
                    || after_indent == "*"
                    || trimmed.starts_with("```")
                    || trimmed.starts_with("~~~")
                {
                    break;
                }
                if let Some(prop) = parse_property_line(trimmed) {
                    if prop.key.eq_ignore_ascii_case(&key_lower) {
                        if let Some(val) = clean_val {
                            let out_nl = if line_nl.is_empty() && line_end < text.len() {
                                nl
                            } else {
                                line_nl
                            };
                            return Some(TextEdit {
                                range: ByteOffset(line_start as u64)..ByteOffset(line_end as u64),
                                replacement: format!("{key_lower}:: {val}{out_nl}"),
                            });
                        }
                        return Some(TextEdit {
                            range: ByteOffset(line_start as u64)..ByteOffset(line_end as u64),
                            replacement: String::new(),
                        });
                    }
                    insert_offset = line_end;
                }
                off = line_end;
            }
            let val = clean_val?;
            let prefix_nl =
                if insert_offset > 0 && text.as_bytes().get(insert_offset - 1) != Some(&b'\n') {
                    nl
                } else {
                    ""
                };
            Some(TextEdit {
                range: ByteOffset(insert_offset as u64)..ByteOffset(insert_offset as u64),
                replacement: format!("{prefix_nl}{key_lower}:: {val}{nl}"),
            })
        }
        DocumentGrammar::OrgOutliner => {
            let (directive, formatted_val) = match (key_lower.as_str(), clean_val) {
                ("title", Some(val)) => ("#+TITLE:".to_owned(), Some(val.to_owned())),
                ("alias" | "aliases", Some(val)) => ("#+ALIAS:".to_owned(), Some(val.to_owned())),
                ("tags" | "filetags", Some(val)) => {
                    ("#+FILETAGS:".to_owned(), Some(format_org_filetags(val)?))
                }
                (_, Some(val)) => (
                    format!("#+{}:", key_trimmed.to_ascii_uppercase()),
                    Some(val.to_owned()),
                ),
                (_, None) => (String::new(), None),
            };
            let matches_key = |kw: &str| {
                let kw_l = kw.to_ascii_lowercase();
                if matches!(key_lower.as_str(), "tags" | "filetags") {
                    matches!(kw_l.as_str(), "tags" | "filetags")
                } else if matches!(key_lower.as_str(), "alias" | "aliases") {
                    matches!(kw_l.as_str(), "alias" | "aliases")
                } else {
                    kw_l == key_lower
                }
            };
            let mut off = 0usize;
            let mut insert_offset = 0usize;
            for raw_line in text.split_inclusive('\n') {
                let line_start = off;
                let line_end = off + raw_line.len();
                let (body, line_nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                    (s, "\r\n")
                } else if let Some(s) = raw_line.strip_suffix('\n') {
                    (s, "\n")
                } else {
                    (raw_line, "")
                };
                let stars = body.bytes().take_while(|&b| b == b'*').count();
                if (1..=16).contains(&stars) && body.as_bytes().get(stars) == Some(&b' ') {
                    break;
                }
                let trimmed = body.trim();
                let upper = trimmed.to_ascii_uppercase();
                if upper.starts_with("#+BEGIN_") {
                    break;
                }
                if let Some(after_hash) = trimmed.strip_prefix("#+")
                    && let Some((raw_kw, _)) = after_hash.split_once(':')
                {
                    let kw = raw_kw.trim();
                    if matches_key(kw) {
                        if let Some(val) = formatted_val {
                            let out_nl = if line_nl.is_empty() && line_end < text.len() {
                                nl
                            } else {
                                line_nl
                            };
                            return Some(TextEdit {
                                range: ByteOffset(line_start as u64)..ByteOffset(line_end as u64),
                                replacement: format!("{directive} {val}{out_nl}"),
                            });
                        }
                        return Some(TextEdit {
                            range: ByteOffset(line_start as u64)..ByteOffset(line_end as u64),
                            replacement: String::new(),
                        });
                    }
                    insert_offset = line_end;
                }
                off = line_end;
            }
            let val = formatted_val?;
            let prefix_nl =
                if insert_offset > 0 && text.as_bytes().get(insert_offset - 1) != Some(&b'\n') {
                    nl
                } else {
                    ""
                };
            Some(TextEdit {
                range: ByteOffset(insert_offset as u64)..ByteOffset(insert_offset as u64),
                replacement: format!("{prefix_nl}{directive} {val}{nl}"),
            })
        }
        DocumentGrammar::ProseSections => None,
    }
}

/// Logseq/Org block callout / admonition kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalloutKind {
    Note,
    Tip,
    Important,
    Warning,
    Caution,
    Quote,
    Pinned,
}

impl CalloutKind {
    /// Returns the uppercase display label for this callout.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Note => "NOTE",
            Self::Tip => "TIP",
            Self::Important => "IMPORTANT",
            Self::Warning => "WARNING",
            Self::Caution => "CAUTION",
            Self::Quote => "QUOTE",
            Self::Pinned => "PINNED",
        }
    }

    /// Returns the semantic CSS class name used by `0 B JS` SSR output.
    #[must_use]
    pub const fn css_class(self) -> &'static str {
        match self {
            Self::Note => "callout-note",
            Self::Tip => "callout-tip",
            Self::Important => "callout-important",
            Self::Warning => "callout-warning",
            Self::Caution => "callout-caution",
            Self::Quote => "callout-quote",
            Self::Pinned => "callout-pinned",
        }
    }
}

/// Parsed callout admonition attached to an outliner block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalloutBlock {
    pub kind: CalloutKind,
    pub body: String,
}

fn match_callout_begin(line: &str) -> Option<CalloutKind> {
    let upper = line.to_ascii_uppercase();
    match upper.as_str() {
        "#+BEGIN_NOTE" => Some(CalloutKind::Note),
        "#+BEGIN_TIP" => Some(CalloutKind::Tip),
        "#+BEGIN_IMPORTANT" => Some(CalloutKind::Important),
        "#+BEGIN_WARNING" => Some(CalloutKind::Warning),
        "#+BEGIN_CAUTION" => Some(CalloutKind::Caution),
        "#+BEGIN_QUOTE" => Some(CalloutKind::Quote),
        "#+BEGIN_PINNED" => Some(CalloutKind::Pinned),
        _ => None,
    }
}

fn is_callout_end(line: &str, kind: CalloutKind) -> bool {
    let expected = format!("#+END_{}", kind.label());
    line.eq_ignore_ascii_case(&expected)
}

/// Extracts a `#+BEGIN_<KIND> ... #+END_<KIND>` callout block from `block`, if present.
#[must_use]
pub fn parse_block_callout(text: &str, block: &OutlinerBlock) -> Option<CalloutBlock> {
    let start = (block.byte_range.start.0 as usize).min(text.len());
    let end = (block.byte_range.end.0 as usize).min(text.len());
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }
    let slice = text.get(start..end)?;
    let mut active_kind: Option<CalloutKind> = None;
    let mut body_lines: Vec<&str> = Vec::new();
    for (line_idx, raw_line) in slice.split_inclusive('\n').enumerate() {
        let mut trimmed = raw_line.trim_end_matches(&['\r', '\n'][..]).trim();
        if line_idx == 0 {
            if let Some(rest) = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("+ "))
            {
                trimmed = rest.trim();
            } else {
                let stars = trimmed.bytes().take_while(|b| *b == b'*').count();
                if stars > 0 && trimmed.as_bytes().get(stars) == Some(&b' ') {
                    trimmed = trimmed[stars + 1..].trim();
                }
            }
        }
        if let Some(kind) = active_kind {
            if is_callout_end(trimmed, kind) {
                let body = body_lines.join("\n").trim().to_owned();
                return (!body.is_empty()).then_some(CalloutBlock { kind, body });
            }
            body_lines.push(trimmed);
        } else if let Some(kind) = match_callout_begin(trimmed) {
            active_kind = Some(kind);
        }
    }
    None
}

/// Replaces only a block's editable body range without touching indentation or bullet syntax.
pub fn replace_block_body_edit(
    tree: &BlockTree,
    block_idx: usize,
    new_body: &str,
) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    Some(TextEdit {
        range: block.content_range.clone(),
        replacement: new_body.to_owned(),
    })
}

/// Reusable Logseq block template parsed from `template:: <name>` properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlinerTemplate {
    pub name: String,
    pub include_parent: bool,
    /// `(relative_depth, body_text)` entries in DFS outline order.
    pub lines: Vec<(u16, String)>,
}

fn civil_ymd_from_unix_days_tpl(days: i64) -> (i32, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u32, d as u32)
}

fn unix_days_from_civil_tpl(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Wraps the first unprotected plain-text match of `target` inside `block_idx` with `[[...]]`.
pub fn link_unlinked_mention_in_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    target: &str,
) -> Option<TextEdit> {
    let needle = target.trim();
    if needle.is_empty()
        || needle
            .chars()
            .any(|c| c.is_control() || matches!(c, '\n' | '\r' | '[' | ']'))
    {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    let start = (block.content_range.start.0 as usize).min(text.len());
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    let needle_chars: Vec<String> = needle.chars().map(|c| c.to_lowercase().collect()).collect();

    let is_word_char = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');

    let mut line_off = 0usize;
    for (line_idx, raw_line) in body.split_inclusive('\n').enumerate() {
        let line_len = raw_line.len();
        let line = raw_line
            .strip_suffix("\r\n")
            .or_else(|| raw_line.strip_suffix('\n'))
            .unwrap_or(raw_line);
        let trimmed = line.trim();
        let skip_line = line_idx > 0
            && (parse_property_line(trimmed).is_some()
                || trimmed.eq_ignore_ascii_case(":PROPERTIES:")
                || trimmed.eq_ignore_ascii_case(":END:")
                || (trimmed.starts_with(':') && trimmed[1..].contains(':')));
        if !skip_line {
            let bytes = line.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                // Skip protected inline spans so links/code/math/macros/URLs are never corrupted.
                if bytes[i] == b'`'
                    && let Some(rel_end) = line[i + 1..].find('`')
                {
                    i += 1 + rel_end + 1;
                    continue;
                }
                if line[i..].starts_with("$$")
                    && !has_odd_leading_backslashes(bytes, i)
                    && let Some(rel_end) = find_unescaped_double_dollar(line, i + 2)
                {
                    i += 2 + rel_end + 2;
                    continue;
                }
                if bytes[i] == b'$'
                    && (i == 0 || bytes[i - 1] != b'$')
                    && !has_odd_leading_backslashes(bytes, i)
                    && i + 1 < bytes.len()
                    && !bytes[i + 1].is_ascii_whitespace()
                    && bytes[i + 1] != b'$'
                {
                    let rest = &line[i + 1..];
                    let rbytes = rest.as_bytes();
                    let mut close_pos = None;
                    let mut j = 0usize;
                    while j < rbytes.len() {
                        if rbytes[j] == b'$' && !has_odd_leading_backslashes(rbytes, j) {
                            close_pos = Some(j);
                            break;
                        }
                        j += 1;
                    }
                    if let Some(rel_end) = close_pos
                        && rel_end > 0
                        && !rbytes[rel_end - 1].is_ascii_whitespace()
                        && !rbytes
                            .get(rel_end + 1)
                            .is_some_and(u8::is_ascii_alphanumeric)
                    {
                        i += 1 + rel_end + 1;
                        continue;
                    }
                }
                if line[i..].starts_with("[[")
                    && let Some(rel_end) = line[i + 2..].find("]]")
                {
                    i += 2 + rel_end + 2;
                    continue;
                }
                if line[i..].starts_with("((")
                    && let Some(rel_end) = line[i + 2..].find("))")
                {
                    i += 2 + rel_end + 2;
                    continue;
                }
                if line[i..].starts_with("{{")
                    && let Some(rel_end) = line[i + 2..].find("}}")
                {
                    i += 2 + rel_end + 2;
                    continue;
                }
                if bytes[i] == b'['
                    && let Some(mid) = line[i + 1..].find("](")
                    && let Some(end_rel) = line[i + 1 + mid + 2..].find(')')
                {
                    i += 1 + mid + 2 + end_rel + 1;
                    continue;
                }
                if (line[i..].starts_with("https://") || line[i..].starts_with("http://"))
                    && (i == 0 || bytes[i - 1].is_ascii_whitespace())
                {
                    let len = line[i..]
                        .find(char::is_whitespace)
                        .unwrap_or(line.len() - i);
                    i += len;
                    continue;
                }

                let prev_ok = line[..i]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !is_word_char(c));
                if prev_ok {
                    let mut matched_bytes = 0usize;
                    let mut matched = true;
                    let mut iter = line[i..].chars();
                    for want in &needle_chars {
                        let Some(ch) = iter.next() else {
                            matched = false;
                            break;
                        };
                        let fold: String = ch.to_lowercase().collect();
                        if fold != *want {
                            matched = false;
                            break;
                        }
                        matched_bytes += ch.len_utf8();
                    }
                    if matched && matched_bytes > 0 {
                        let next_ok = line[i + matched_bytes..]
                            .chars()
                            .next()
                            .is_none_or(|c| !is_word_char(c));
                        if next_ok {
                            let abs_start = start + line_off + i;
                            let abs_end = abs_start + matched_bytes;
                            let original = &line[i..i + matched_bytes];
                            return Some(TextEdit {
                                range: ByteOffset(abs_start as u64)..ByteOffset(abs_end as u64),
                                replacement: format!("[[{original}]]"),
                            });
                        }
                    }
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
        line_off += line_len;
    }
    None
}

/// Wraps the first unprotected plain-text match of `target` across all blocks in `tree`.
pub fn link_unlinked_mention_edit(text: &str, tree: &BlockTree, target: &str) -> Option<TextEdit> {
    (0..tree.blocks.len())
        .find_map(|idx| link_unlinked_mention_in_block_edit(text, tree, idx, target))
}

/// Extracts all `template:: <name>` subtrees from a parsed outliner document.
pub fn extract_templates(text: &str, tree: &BlockTree) -> Vec<OutlinerTemplate> {
    let mut out = Vec::new();
    for (idx, block) in tree.blocks.iter().enumerate() {
        let Some(name_prop) = block.properties.iter().find(|p| p.key == "template") else {
            continue;
        };
        let name = name_prop.value.trim();
        if name.is_empty() || name.chars().count() > 128 {
            continue;
        }
        let include_parent = !block
            .properties
            .iter()
            .find(|p| p.key == "template-including-parent")
            .is_some_and(|p| p.value.trim().eq_ignore_ascii_case("false"));
        let end = subtree_end_idx(tree, idx).min(idx.saturating_add(64));
        let base_depth = block.depth;
        let mut lines = Vec::new();
        for (cur_idx, cur) in tree.blocks.iter().enumerate().take(end).skip(idx) {
            if cur_idx == idx && !include_parent {
                continue;
            }
            let raw_rel = cur.depth.saturating_sub(base_depth);
            let rel_depth = if include_parent {
                raw_rel
            } else {
                raw_rel.saturating_sub(1)
            };
            let start = cur.content_range.start.0 as usize;
            let stop = (cur.content_range.end.0 as usize).min(text.len());
            let body = text.get(start..stop).unwrap_or("").trim().to_owned();
            lines.push((rel_depth, body));
        }
        if !lines.is_empty() {
            out.push(OutlinerTemplate {
                name: name.to_owned(),
                include_parent,
                lines,
            });
        }
    }
    out
}

/// Expands passive `<% today %>`, `<% tomorrow %>`, and `<% yesterday %>` placeholders.
pub fn expand_template_placeholders(body: &str, today_ymd: (i32, u32, u32)) -> String {
    let today_days = unix_days_from_civil_tpl(today_ymd.0, today_ymd.1, today_ymd.2);
    let fmt_day = |delta: i64| -> String {
        let (y, m, d) = civil_ymd_from_unix_days_tpl(today_days.saturating_add(delta));
        format!("[[{y:04}-{m:02}-{d:02}]]")
    };
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(open) = rest.find("<%") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("%>") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let token = after[..close].trim().to_ascii_lowercase();
        match token.as_str() {
            "today" => out.push_str(&fmt_day(0)),
            "tomorrow" => out.push_str(&fmt_day(1)),
            "yesterday" => out.push_str(&fmt_day(-1)),
            _ => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// Inserts an expanded [`OutlinerTemplate`] cleanly after `block_idx`'s subtree.
pub fn insert_template_after_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    template: &OutlinerTemplate,
    today_ymd: (i32, u32, u32),
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) || template.lines.is_empty()
    {
        return None;
    }
    let root = tree.blocks.get(block_idx)?;
    let (_, sub_end) = subtree_byte_range(tree, block_idx)?;
    let base_depth = root.depth;
    let mut replacement = String::new();
    if sub_end > 0
        && !text
            .as_bytes()
            .get(sub_end - 1)
            .is_some_and(|b| *b == b'\n')
    {
        replacement.push('\n');
    }
    for (rel_depth, raw_body) in &template.lines {
        let expanded = expand_template_placeholders(raw_body, today_ymd);
        let depth = base_depth.saturating_add(*rel_depth);
        match tree.grammar {
            DocumentGrammar::BulletOutliner => {
                replacement.push_str(&"  ".repeat(usize::from(depth)));
                replacement.push_str("- ");
            }
            DocumentGrammar::OrgOutliner => {
                let stars = (usize::from(depth) + 1).clamp(1, 16);
                for _ in 0..stars {
                    replacement.push('*');
                }
                replacement.push(' ');
            }
            DocumentGrammar::ProseSections => return None,
        }
        replacement.push_str(&expanded);
        replacement.push('\n');
    }
    Some(TextEdit {
        range: ByteOffset(sub_end as u64)..ByteOffset(sub_end as u64),
        replacement,
    })
}

/// Validates a custom Logseq macro identifier (non-builtin, `^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`).
pub fn is_valid_macro_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "embed"
            | "embed-code"
            | "embed-thread"
            | "embed-terminal"
            | "cloze"
            | "query"
            | "video"
            | "renderer"
    )
}

/// Validates a safe single-line declarative macro template (`<= 256` bytes, no HTML/JS/BiDi).
pub fn is_safe_macro_template(tpl: &str) -> bool {
    if tpl.is_empty() || tpl.len() > 256 {
        return false;
    }
    if tpl.contains('\n')
        || tpl.contains('\r')
        || tpl.contains('<')
        || tpl.contains('>')
        || tpl.chars().any(srx_proto::is_invisible_or_control)
    {
        return false;
    }
    let lower = tpl.to_ascii_lowercase();
    !lower.contains("javascript:") && !lower.contains("data:")
}

/// Parses `[outliner.macros]` entries from `.srx/logseq.toml` (capped at `64` validated entries).
pub fn parse_outliner_macros_toml(raw: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut in_macros = false;
    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_macros = trimmed == "[outliner.macros]";
            continue;
        }
        if !in_macros || out.len() >= 64 {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().trim_matches('"').trim_matches('\'');
        let val_raw = v.trim();
        let val = if let Some(inner) = val_raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            inner.replace("\\\"", "\"").replace("\\\\", "\\")
        } else if let Some(inner) = val_raw
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
        {
            inner.to_owned()
        } else {
            continue;
        };
        if is_valid_macro_name(key) && is_safe_macro_template(&val) {
            out.insert(key.to_ascii_lowercase(), val);
        }
    }
    out
}

/// Expands a declarative macro once with `$1..$9` substitution (non-recursive, `<= 512` bytes).
pub fn expand_outliner_macro(
    name: &str,
    args: &[String],
    macros: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    let tpl = macros.get(name).or_else(|| macros.get(&lower))?;
    if !is_safe_macro_template(tpl) {
        return None;
    }
    let mut out = String::new();
    let bytes = tpl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 512 {
        if bytes[i] == b'$'
            && let Some(&d) = bytes.get(i + 1)
            && d.is_ascii_digit()
            && d != b'0'
        {
            let idx = usize::from(d - b'1');
            if let Some(arg) = args.get(idx) {
                for ch in arg.chars() {
                    if srx_proto::is_invisible_or_control(ch) {
                        continue;
                    }
                    if out.len() + ch.len_utf8() > 512 {
                        break;
                    }
                    out.push(ch);
                }
            }
            i += 2;
            continue;
        }
        let Some(ch) = tpl[i..].chars().next() else {
            break;
        };
        if out.len() + ch.len_utf8() > 512 {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

/// Validates and normalizes a vault-local raster asset path (`assets/<name>.(png|jpg|jpeg|webp)`).
pub fn normalize_vault_asset_rel_path(raw: &str) -> Option<String> {
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix("file:") {
        s = stripped;
    }
    if let Some(stripped) = s.strip_prefix("./") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("../") {
        s = stripped;
    }
    let rest = s.strip_prefix("assets/")?;
    if rest.is_empty()
        || rest.len() > 120
        || rest.starts_with('.')
        || rest.contains('/')
        || rest.contains('\\')
        || rest.contains("..")
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let lower = rest.to_ascii_lowercase();
    if !(lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp"))
    {
        return None;
    }
    Some(format!("assets/{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::{RopeBuffer, TextBuffer};
    use proptest::prelude::*;

    #[test]
    fn bare_pages_outside_marked_vault_stays_prose_sections() {
        let doc = "- item one\n- item two\n";
        assert_eq!(
            detect_document_grammar("pages/index.md", false, doc),
            DocumentGrammar::ProseSections
        );
        let tree = parse_outliner("pages/index.md", false, doc);
        assert_eq!(tree.grammar, DocumentGrammar::ProseSections);
        assert!(indent_block_edit(&tree, 0).is_none());
    }

    #[test]
    fn sync_markers_and_plan_files_stay_prose_sections() {
        let sync_doc = "- bullet\n<!-- srx:sync:start:counts -->\n<!-- srx:sync:end:counts -->\n";
        assert_eq!(
            detect_document_grammar("pages/doc.md", true, sync_doc),
            DocumentGrammar::ProseSections
        );
        let plan_doc = "- task bullet\n";
        assert_eq!(
            detect_document_grammar("plan/tasks/t-01.md", true, plan_doc),
            DocumentGrammar::ProseSections
        );
    }

    #[test]
    fn bullet_outliner_parses_links_props_tasks_embeds_and_hierarchy() {
        let doc = "- TODO [#A] Review [[Architecture]] #design ((1111-2222)) {{embed-code src/lib.rs:10}} {{embed-thread thr-1}} {{embed-terminal build}}\n  id:: abc-123\n  owner:: sarvex\n  - Child note https://sharbh.dev\n";
        let tree = parse_outliner("journals/2026_12_26.md", true, doc);
        assert_eq!(tree.grammar, DocumentGrammar::BulletOutliner);
        assert!(!tree.raw_fallback);
        assert_eq!(tree.blocks.len(), 2);
        let b0 = &tree.blocks[0];
        assert_eq!(b0.depth, 0);
        assert_eq!(b0.parent, None);
        assert_eq!(b0.explicit_uuid.as_deref(), Some("abc-123"));
        assert_eq!(b0.task_state, Some(TaskMarker::Todo));
        assert_eq!(b0.priority, Some(1));
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Page && l.target == "Architecture")
        );
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Tag && l.target == "design")
        );
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Block && l.target == "1111-2222")
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::EmbedCode(v) if v == "src/lib.rs:10"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::EmbedThread(v) if v == "thr-1"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::EmbedTerminal(v) if v == "build"))
        );
        assert_eq!(tree.blocks[1].depth, 1);
        assert_eq!(tree.blocks[1].parent, Some(0));

        assert!(matches!(
            live_preview_for_block(doc, b0, true, false),
            BlockPreview::Raw(_)
        ));
        assert!(matches!(
            live_preview_for_block(doc, b0, false, false),
            BlockPreview::Rendered(_)
        ));
    }

    #[test]
    fn raw_fallback_triggers_above_600_kib() {
        let oversized = "- a\n".repeat((MAX_OUTLINER_BYTES / 4) + 16);
        assert!(oversized.len() > MAX_OUTLINER_BYTES);
        let tree = parse_outliner("journals/2026_12_26.md", true, &oversized);
        assert!(tree.raw_fallback);
        assert!(tree.blocks.is_empty());
    }

    #[test]
    fn slug_and_url_safety_guards_reject_traversal_reserved_and_unsafe_schemes() {
        assert_eq!(
            normalize_page_slug("My Note").ok().as_deref(),
            Some("my note")
        );
        assert_eq!(
            normalize_page_slug("Project/Design").ok().as_deref(),
            Some("project/design")
        );
        assert_eq!(
            normalize_page_slug("Project___Design").ok().as_deref(),
            Some("project/design")
        );
        assert!(normalize_page_slug("../etc/passwd").is_err());
        assert!(normalize_page_slug("/etc/passwd").is_err());
        assert!(normalize_page_slug("foo//bar").is_err());
        assert!(normalize_page_slug("foo/").is_err());
        assert!(normalize_page_slug("foo\\bar").is_err());
        assert!(normalize_page_slug("proj/CON").is_err());
        assert!(normalize_page_slug("CON").is_err());
        assert!(normalize_page_slug("nul.md").is_err());
        assert!(is_safe_property_url("https://sharbh.dev"));
        assert!(is_safe_property_url("http://localhost:3000"));
        assert!(!is_safe_property_url("javascript:alert(1)"));
        assert!(!is_safe_property_url("file:///etc/passwd"));
        assert!(!is_safe_property_url("data:text/html,hi"));
    }

    #[test]
    fn normalize_page_slug_nfc_normalizes_unicode() {
        // "café" with a combining acute (NFD, as a Mac types it) and precomposed (NFC).
        let nfd = "caf\u{65}\u{301}";
        let nfc = "caf\u{e9}";
        let from_nfd = normalize_page_slug(nfd).unwrap_or_else(|e| panic!("nfd: {e}"));
        let from_nfc = normalize_page_slug(nfc).unwrap_or_else(|e| panic!("nfc: {e}"));
        assert_eq!(from_nfd, from_nfc, "NFD and NFC titles must share one slug");
        assert_eq!(from_nfd, "caf\u{e9}", "the slug must be NFC (precomposed)");
    }

    #[test]
    fn task_toggle_and_indent_outdent_produce_exact_edits() {
        let doc = "- TODO Ship core\n";
        let tree = parse_outliner("journals/2026_12_26.md", true, doc);
        let mut buf = RopeBuffer::from_str(doc);
        let Some(toggle) = toggle_task_edit(doc, &tree, 0) else {
            panic!("missing toggle edit");
        };
        assert!(buf.apply_batch(buf.rev(), &[toggle]).is_ok());
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
                .unwrap_or_default(),
            "- DOING Ship core\n"
        );

        let Some(indent) = indent_block_edit(&tree, 0) else {
            panic!("missing indent edit");
        };
        let mut buf2 = RopeBuffer::from_str(doc);
        assert!(buf2.apply_batch(buf2.rev(), &[indent]).is_ok());
        let indented = buf2
            .slice_utf8(ByteOffset(0)..buf2.len_bytes())
            .unwrap_or_default();
        assert_eq!(indented, "  - TODO Ship core\n");

        let tree2 = parse_outliner("journals/2026_12_26.md", true, &indented);
        let Some(outdent) = outdent_block_edit(&indented, &tree2, 0) else {
            panic!("missing outdent edit");
        };
        assert!(buf2.apply_batch(buf2.rev(), &[outdent]).is_ok());
        assert_eq!(
            buf2.slice_utf8(ByteOffset(0)..buf2.len_bytes())
                .unwrap_or_default(),
            doc
        );
    }

    proptest! {
        #[test]
        fn prose_body_replace_preserves_surrounding_lines(
            prefix in "[a-zA-Z0-9😀]{1,12}",
            body in "[a-zA-Z0-9 🚀]{1,24}",
            next in "[a-zA-Z0-9 ]{0,12}",
        ) {
            let doc = format!("{prefix}\n{next}\n");
            let tree = parse_outliner("README.md", false, &doc);
            if let Some(edit) = replace_block_body_edit(&tree, 0, &body) {
                let mut buf = RopeBuffer::from_str(&doc);
                prop_assert!(buf.apply_batch(buf.rev(), &[edit]).is_ok());
                let updated = buf
                    .slice_utf8(ByteOffset(0)..buf.len_bytes())
                    .unwrap_or_default();
                let expected_suffix = format!("\n{next}\n");
                prop_assert!(updated.contains(&body));
                prop_assert!(updated.ends_with(&expected_suffix));
            }
        }
    }

    #[test]
    fn org_outliner_parses_headlines_drawers_links_tags_and_passive_src() {
        let org = "#+TITLE: Architecture Notes\n* TODO [#A] Core Design :rust:arch:\n:PROPERTIES:\n:ID: org-uuid-1\n:OWNER: sarvex\n:END:\nSee [[file:specs/proto.org][Proto Spec]] and ((1111-2222)).\n#+BEGIN_SRC sh\nrm -rf / # never executed\n#+END_SRC\n** DONE Subtask\n";
        assert_eq!(
            detect_document_grammar("pages/arch.org", false, org),
            DocumentGrammar::ProseSections
        );
        let tree = parse_outliner("pages/arch.org", true, org);
        assert_eq!(tree.grammar, DocumentGrammar::OrgOutliner);
        assert!(!tree.raw_fallback);
        assert_eq!(tree.blocks.len(), 3);
        let h1 = &tree.blocks[1];
        assert_eq!(h1.depth, 0);
        assert_eq!(h1.task_state, Some(TaskMarker::Todo));
        assert_eq!(h1.priority, Some(1));
        assert_eq!(h1.explicit_uuid.as_deref(), Some("org-uuid-1"));
        assert!(
            h1.properties
                .iter()
                .any(|p| p.key == "owner" && p.value == "sarvex")
        );
        assert!(
            h1.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Tag && l.target == "rust")
        );
        assert!(
            h1.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Page && l.target == "proto")
        );
        let h2 = &tree.blocks[2];
        assert_eq!(h2.depth, 1);
        assert_eq!(h2.parent, Some(1));
        assert_eq!(h2.task_state, Some(TaskMarker::Done));

        let big = "* item\n".repeat((MAX_OUTLINER_BYTES / 7) + 16);
        let big_tree = parse_outliner("pages/big.org", true, &big);
        assert_eq!(big_tree.grammar, DocumentGrammar::OrgOutliner);
        assert!(big_tree.raw_fallback);
    }

    #[test]
    fn multiline_blocks_frontmatter_inline_code_precedence_and_planning_dates() {
        let doc = "title:: My Vault Page\nalias:: mvp, alpha\n- TODO Review [[Main]] SCHEDULED: <2026-12-28 Mon 09:30>\n  Continuation with [[Second]] and #real-tag and `[[NotALink]]` and `#not-a-tag`\n  ==hi== ~~gone~~ #[[Multi Word]] [lbl]([[Aliased]]) {{embed [[EmbP]]}} {{embed ((u-99))}} {{cloze ans}}\n  id:: block-1\n  - Child\n";
        let tree = parse_outliner("pages/mvp.md", true, doc);
        assert_eq!(tree.grammar, DocumentGrammar::BulletOutliner);
        assert_eq!(tree.page_properties.len(), 2);
        assert_eq!(tree.page_properties[0].key, "title");
        let b0 = &tree.blocks[0];
        assert_eq!(b0.explicit_uuid.as_deref(), Some("block-1"));
        assert!(b0.scheduled_ns.is_some());
        assert!(b0.due_ns().is_some());
        assert!(b0.links.iter().any(|l| l.target == "Main"));
        assert!(b0.links.iter().any(|l| l.target == "Second"));
        assert!(b0.links.iter().any(|l| l.target == "real-tag"));
        assert!(b0.links.iter().any(|l| l.target == "Multi Word"));
        assert!(b0.links.iter().any(|l| l.target == "Aliased"));
        assert!(b0.links.iter().any(|l| l.target == "EmbP"));
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Block && l.target == "u-99")
        );
        assert!(!b0.links.iter().any(|l| l.target == "NotALink"));
        assert!(!b0.links.iter().any(|l| l.target == "not-a-tag"));
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Highlight(v) if v == "hi"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Strike(v) if v == "gone"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Cloze(v) if v == "ans"))
        );
    }

    #[test]
    fn org_outliner_emits_no_bogus_file_brackets_link() {
        let org = "* TODO See [[file:specs/proto.org][Proto Spec]]\n";
        let tree = parse_outliner("pages/org.org", true, org);
        let h = &tree.blocks[0];
        assert!(
            h.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Page && l.target == "proto")
        );
        assert!(!h.links.iter().any(|l| l.target.contains("][")));
    }

    #[test]
    fn labeled_external_links_parse_safely_in_markdown_and_org() {
        let md = "- Read [Sharbh Docs](https://sharbh.dev) and [note] see [API](http://localhost:8080/api) not [bad](javascript:alert(1)) or [local](file:///etc/passwd) or ![img](https://example.com/a.png)\n";
        let tree = parse_outliner("journals/2026_12_28.md", true, md);
        let spans = &tree.blocks[0].spans;
        assert!(spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::ExternalLink { label, url }
                    if label == "Sharbh Docs" && url == "https://sharbh.dev"
            )
        }));
        assert!(spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::ExternalLink { label, url }
                    if label == "API" && url == "http://localhost:8080/api"
            )
        }));
        assert!(
            spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Text(t) if t.contains("[note] see ")))
        );
        assert!(
            !spans
                .iter()
                .any(|s| matches!(s, InlineSpan::ExternalLink { url, .. } if url.contains("javascript:") || url.contains("file:") || url.contains("a.png")))
        );
        assert!(!spans.iter().any(
            |s| matches!(s, InlineSpan::Url(u) if u.contains("javascript:") || u.contains("file:"))
        ));

        let org = "* See [[https://sharbh.dev][Sharbh Org]] and [[https://example.org]]\n";
        let org_tree = parse_outliner("pages/links.org", true, org);
        let org_spans = &org_tree.blocks[0].spans;
        assert!(org_spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::ExternalLink { label, url }
                    if label == "Sharbh Org" && url == "https://sharbh.dev"
            )
        }));
        assert!(
            org_spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Url(u) if u == "https://example.org"))
        );
    }

    #[test]
    fn subtree_move_split_merge_priority_workflow_and_uuid_ops()
    -> Result<(), Box<dyn std::error::Error>> {
        let doc = "- First\n  - Child A\n- Second\n";
        let tree = parse_outliner("journals/2026_12_27.md", true, doc);
        let edit_down = move_subtree_down_edit(doc, &tree, 0).ok_or("move down")?;
        let mut buf = RopeBuffer::from_str(doc);
        buf.apply_batch(buf.rev(), &[edit_down])?;
        let moved = buf
            .slice_utf8(ByteOffset(0)..buf.len_bytes())
            .unwrap_or_default();
        assert_eq!(moved, "- Second\n- First\n  - Child A\n");

        let t2 = parse_outliner("journals/2026_12_27.md", true, "- alpha beta\n");
        let sp = split_block_edit("- alpha beta\n", &t2, 0, 6).ok_or("split")?;
        let mut b2 = RopeBuffer::from_str("- alpha beta\n");
        b2.apply_batch(b2.rev(), &[sp])?;
        assert_eq!(
            b2.slice_utf8(ByteOffset(0)..b2.len_bytes())
                .unwrap_or_default(),
            "- alpha \n- beta\n"
        );

        let wf = toggle_task_with_workflow_edit("- alpha beta\n", &t2, 0, true).ok_or("wf")?;
        let mut b3 = RopeBuffer::from_str("- alpha beta\n");
        b3.apply_batch(b3.rev(), &[wf])?;
        assert_eq!(
            b3.slice_utf8(ByteOffset(0)..b3.len_bytes())
                .unwrap_or_default(),
            "- LATER alpha beta\n"
        );

        let pr = cycle_priority_edit("- alpha beta\n", &t2, 0).ok_or("prio")?;
        let mut b4 = RopeBuffer::from_str("- alpha beta\n");
        b4.apply_batch(b4.rev(), &[pr])?;
        assert_eq!(
            b4.slice_utf8(ByteOffset(0)..b4.len_bytes())
                .unwrap_or_default(),
            "- [#A] alpha beta\n"
        );

        let uid = ensure_block_uuid_edit("- alpha beta\n", &t2, 0, "u-123").ok_or("uuid")?;
        let mut b5 = RopeBuffer::from_str("- alpha beta\n");
        b5.apply_batch(b5.rev(), &[uid])?;
        assert_eq!(
            b5.slice_utf8(ByteOffset(0)..b5.len_bytes())
                .unwrap_or_default(),
            "- alpha beta\n  id:: u-123\n"
        );
        Ok(())
    }

    #[test]
    fn org_outliner_structural_edits_demote_promote_split_merge_move_and_delete()
    -> Result<(), Box<dyn std::error::Error>> {
        let apply = |src: &str, edit: TextEdit| -> Result<String, Box<dyn std::error::Error>> {
            let mut b = RopeBuffer::from_str(src);
            b.apply_batch(b.rev(), &[edit])?;
            Ok(b.slice_utf8(ByteOffset(0)..b.len_bytes())
                .unwrap_or_default())
        };

        let doc = "* First\n:PROPERTIES:\n:ID: u-1\n:END:\n** Child A\n* Second\n";
        let tree = parse_outliner("pages/spec.org", true, doc);
        assert_eq!(tree.grammar, DocumentGrammar::OrgOutliner);

        let demoted = apply(doc, indent_subtree_edit(doc, &tree, 0).ok_or("demote")?)?;
        assert!(
            demoted.starts_with("** First\n:PROPERTIES:\n:ID: u-1\n:END:\n*** Child A\n* Second\n")
        );

        let dtree = parse_outliner("pages/spec.org", true, &demoted);
        let promoted = apply(
            &demoted,
            outdent_subtree_edit(&demoted, &dtree, 0).ok_or("promote")?,
        )?;
        assert_eq!(promoted, doc);
        assert!(outdent_subtree_edit(doc, &tree, 0).is_none());

        let moved = apply(
            doc,
            move_subtree_down_edit(doc, &tree, 0).ok_or("move down")?,
        )?;
        assert!(moved.starts_with("* Second\n* First\n"));

        let mtree = parse_outliner("pages/spec.org", true, &moved);
        let moved_back = apply(
            &moved,
            move_subtree_up_edit(&moved, &mtree, 1).ok_or("move up")?,
        )?;
        assert_eq!(moved_back, doc);

        let sib = apply(
            doc,
            insert_sibling_block_edit(doc, &tree, 0, "Middle").ok_or("sibling")?,
        )?;
        assert!(sib.contains("* Middle\n* Second\n"));

        let deleted = apply(doc, delete_subtree_edit(&tree, 0).ok_or("delete")?)?;
        assert_eq!(deleted, "* Second\n");

        let pair = "** alpha beta\n";
        let ptree = parse_outliner("pages/p.org", true, pair);
        let split = apply(pair, split_block_edit(pair, &ptree, 0, 6).ok_or("split")?)?;
        assert_eq!(split, "** alpha \n** beta\n");

        let stree = parse_outliner("pages/p.org", true, &split);
        let merged = apply(
            &split,
            merge_with_previous_block_edit(&split, &stree, 1).ok_or("merge")?,
        )?;
        assert_eq!(merged, "** alpha beta\n");

        // 16-star heading refuses further demotion.
        let deep = format!("{} Deep\n", "*".repeat(16));
        let deep_tree = parse_outliner("pages/deep.org", true, &deep);
        assert!(indent_block_edit(&deep_tree, 0).is_none());
        assert!(indent_subtree_edit(&deep, &deep_tree, 0).is_none());
        Ok(())
    }

    #[test]
    fn extract_and_insert_templates_md_and_org_with_date_placeholders() -> Result<(), &'static str>
    {
        let tpl_doc = "- Standup\n  template:: standup\n  template-including-parent:: false\n  - Yesterday <% yesterday %>\n  - Today <% today %>\n  - Tomorrow <% tomorrow %>\n- Full\n  template:: full\n  - Child\n";
        let tpl_tree = parse_outliner("pages/templates.md", true, tpl_doc);
        let tpls = extract_templates(tpl_doc, &tpl_tree);
        assert_eq!(tpls.len(), 2);
        assert!(!tpls[0].include_parent);
        assert_eq!(tpls[0].lines.len(), 3);
        assert!(tpls[1].include_parent);
        assert_eq!(tpls[1].lines.len(), 2);

        let target_md = "- Notes\n";
        let target_tree = parse_outliner("journals/2026_12_28.md", true, target_md);
        let edit_md =
            insert_template_after_block_edit(target_md, &target_tree, 0, &tpls[0], (2026, 12, 28))
                .ok_or("md template edit")?;
        let mut out_md = target_md.to_owned();
        out_md.replace_range(
            edit_md.range.start.0 as usize..edit_md.range.end.0 as usize,
            &edit_md.replacement,
        );
        assert!(out_md.contains("- Yesterday [[2026-12-27]]\n"));
        assert!(out_md.contains("- Today [[2026-12-28]]\n"));
        assert!(out_md.contains("- Tomorrow [[2026-12-29]]\n"));
        assert!(!out_md.contains("Standup"));

        let target_org = "* Notes\n";
        let org_tree = parse_outliner("journals/2026_12_28.org", true, target_org);
        let edit_org =
            insert_template_after_block_edit(target_org, &org_tree, 0, &tpls[1], (2026, 12, 28))
                .ok_or("org template edit")?;
        let mut out_org = target_org.to_owned();
        out_org.replace_range(
            edit_org.range.start.0 as usize..edit_org.range.end.0 as usize,
            &edit_org.replacement,
        );
        assert!(out_org.contains("* Full\n** Child\n"));
        Ok(())
    }

    #[test]
    fn canceled_us_spelling_parses_and_cycles() {
        let src = "- CANCELED Old task\n";
        let tree = parse_outliner("journals/2026_12_28.md", true, src);
        assert_eq!(tree.blocks.len(), 1);
        assert_eq!(tree.blocks[0].task_state, Some(TaskMarker::Cancelled));
        let edit = toggle_task_edit(src, &tree, 0)
            .unwrap_or_else(|| panic!("expected toggle edit for CANCELED"));
        let mut out = src.to_owned();
        out.replace_range(
            edit.range.start.0 as usize..edit.range.end.0 as usize,
            &edit.replacement,
        );
        assert_eq!(out, "- TODO Old task\n");
    }

    #[test]
    fn repeating_task_completion_advances_date_and_resets_marker() {
        let src = "- DOING Standup\n  SCHEDULED: <2026-12-28 Mon 09:00 +1w>\n";
        let tree = parse_outliner("journals/2026_12_28.md", true, src);
        let edit = toggle_task_with_workflow_edit(src, &tree, 0, false)
            .unwrap_or_else(|| panic!("expected repeating task edit"));
        let mut out = src.to_owned();
        out.replace_range(
            edit.range.start.0 as usize..edit.range.end.0 as usize,
            &edit.replacement,
        );
        assert_eq!(
            out,
            "- TODO Standup\n  SCHEDULED: <2027-01-04 Mon 09:00 +1w>\n"
        );

        let monthly = "- NOW Rent DEADLINE: <2026-01-31 Sat +1m>\n";
        let mtree = parse_outliner("journals/2026_01_31.md", true, monthly);
        let medit = toggle_task_with_workflow_edit(monthly, &mtree, 0, true)
            .unwrap_or_else(|| panic!("expected monthly repeating task edit"));
        let mut mout = monthly.to_owned();
        mout.replace_range(
            medit.range.start.0 as usize..medit.range.end.0 as usize,
            &medit.replacement,
        );
        assert_eq!(mout, "- LATER Rent DEADLINE: <2026-02-28 Sat +1m>\n");
    }

    #[test]
    fn initial_collapsed_indices_detects_collapsed_true_property() {
        let src = "- Parent\n  collapsed:: true\n  - Hidden\n- Open\n  collapsed:: false\n";
        let tree = parse_outliner("pages/fold.md", true, src);
        let collapsed = initial_collapsed_indices(&tree);
        assert!(collapsed.contains(&0));
        assert!(!collapsed.contains(&2));
    }

    #[test]
    fn toggle_collapsed_property_edit_roundtrips_markdown_and_org()
    -> Result<(), Box<dyn std::error::Error>> {
        let apply = |src: &str, edit: TextEdit| {
            let mut out = src.to_owned();
            out.replace_range(
                edit.range.start.0 as usize..edit.range.end.0 as usize,
                &edit.replacement,
            );
            out
        };

        // Markdown add -> remove restores original text.
        let md = "- Parent\n  - Child\n";
        let t1 = parse_outliner("pages/fold.md", true, md);
        let e1 = toggle_collapsed_property_edit(md, &t1, 0).ok_or("add collapsed")?;
        let md_folded = apply(md, e1);
        assert_eq!(md_folded, "- Parent\n  collapsed:: true\n  - Child\n");
        let t2 = parse_outliner("pages/fold.md", true, &md_folded);
        assert!(initial_collapsed_indices(&t2).contains(&0));
        let e2 = toggle_collapsed_property_edit(&md_folded, &t2, 0).ok_or("remove collapsed")?;
        assert_eq!(apply(&md_folded, e2), md);

        // Markdown collapsed:: false flips to true.
        let md_false = "- Open\n  collapsed:: false\n";
        let tf = parse_outliner("pages/fold.md", true, md_false);
        let ef = toggle_collapsed_property_edit(md_false, &tf, 0).ok_or("flip false to true")?;
        assert_eq!(apply(md_false, ef), "- Open\n  collapsed:: true\n");

        // Org without drawer inserts drawer, second toggle removes property line.
        let org = "* Heading\n** Child\n";
        let to1 = parse_outliner("pages/fold.org", true, org);
        let eo1 = toggle_collapsed_property_edit(org, &to1, 0).ok_or("org add drawer")?;
        let org_folded = apply(org, eo1);
        assert!(org_folded.contains(":PROPERTIES:\n:collapsed: true\n:END:\n"));
        let to2 = parse_outliner("pages/fold.org", true, &org_folded);
        let eo2 = toggle_collapsed_property_edit(&org_folded, &to2, 0).ok_or("org remove")?;
        assert!(!apply(&org_folded, eo2).contains(":collapsed:"));

        // Org with existing drawer inserts before :END:.
        let org_d = "* Heading\n:PROPERTIES:\n:ID: abc\n:END:\n";
        let td1 = parse_outliner("pages/fold.org", true, org_d);
        let ed1 = toggle_collapsed_property_edit(org_d, &td1, 0).ok_or("insert inside drawer")?;
        let org_df = apply(org_d, ed1);
        assert_eq!(
            org_df,
            "* Heading\n:PROPERTIES:\n:ID: abc\n:collapsed: true\n:END:\n"
        );
        let td2 = parse_outliner("pages/fold.org", true, &org_df);
        let ed2 = toggle_collapsed_property_edit(&org_df, &td2, 0).ok_or("remove inside drawer")?;
        assert_eq!(apply(&org_df, ed2), org_d);

        // ProseSections returns None.
        let prose = "Ordinary paragraph.\n";
        let tp = parse_outliner("README.md", true, prose);
        assert!(toggle_collapsed_property_edit(prose, &tp, 0).is_none());
        Ok(())
    }

    #[test]
    fn link_unlinked_mention_wraps_plain_word_and_skips_protected_spans()
    -> Result<(), Box<dyn std::error::Error>> {
        let apply = |src: &str, edit: TextEdit| {
            let mut out = src.to_owned();
            out.replace_range(
                edit.range.start.0 as usize..edit.range.end.0 as usize,
                &edit.replacement,
            );
            out
        };

        let md = "- Skip `Architecture`, [[Architecture]], https://architecture.dev, [Architecture](https://example.com), Architectures\n  alias:: Architecture\n- Review Architecture notes\n";
        let tree = parse_outliner("pages/ref.md", true, md);
        assert!(link_unlinked_mention_in_block_edit(md, &tree, 0, "architecture").is_none());
        let edit = link_unlinked_mention_edit(md, &tree, "architecture").ok_or("link mention")?;
        let out = apply(md, edit);
        assert!(out.contains("- Review [[Architecture]] notes\n"));
        assert!(out.contains("alias:: Architecture\n"));
        assert!(out.contains("`Architecture`"));

        let org = "* Talk about architecture today\n";
        let org_tree = parse_outliner("pages/ref.org", true, org);
        let oe = link_unlinked_mention_edit(org, &org_tree, "Architecture").ok_or("org link")?;
        assert_eq!(apply(org, oe), "* Talk about [[architecture]] today\n");
        Ok(())
    }

    #[test]
    fn remap_block_index_boundary_insertion_table() {
        // A pure insertion at a block start. The fold must follow the block that
        // still holds the old text, never land on a wrong block.
        // (name, src, is_bullet, fold_idx, inserted, expected)
        type Case = (
            &'static str,
            &'static str,
            bool,
            usize,
            &'static str,
            Option<usize>,
        );
        let cases: &[Case] = &[
            (
                "char into prose",
                "Hello world\n\nSecond para\n",
                false,
                1,
                "x",
                Some(1),
            ),
            (
                "blocks then char",
                "Hello world\n\nSecond para\n",
                false,
                1,
                "New\n\nx",
                Some(2),
            ),
            (
                "blocks only",
                "Hello world\n\nSecond para\n",
                false,
                1,
                "New para\n\n",
                Some(2),
            ),
            (
                "at file start",
                "Hello world\n\nSecond para\n",
                false,
                0,
                "New para\n\nx",
                Some(1),
            ),
            (
                "bullet before bullet",
                "- A\n- B\n- C\n",
                true,
                1,
                "- X\n",
                Some(2),
            ),
            (
                "bullet split prefix",
                "- A\n- B\n- C\n",
                true,
                1,
                "- X\n- ",
                Some(2),
            ),
        ];
        for (name, src, is_bullet, fold, ins, expected) in cases {
            let old_tree = parse_outliner("pages/t.md", *is_bullet, src);
            let at = old_tree.blocks[*fold].byte_range.start.0 as usize;
            let edit = TextEdit {
                range: ByteOffset(at as u64)..ByteOffset(at as u64),
                replacement: (*ins).to_owned(),
            };
            let mut next = src.to_string();
            next.insert_str(at, ins);
            let new_tree = parse_outliner("pages/t.md", *is_bullet, &next);
            assert_eq!(
                remap_block_index_after_edit(&old_tree, *fold, &edit, &new_tree),
                *expected,
                "{name}: {next:?}"
            );
        }
        // "x" before a folded bullet: the line is no longer a bullet. The fold drops,
        // or maps to a block that still holds "B"; it must never land on a wrong block.
        let src = "- A\n- B\n- C\n";
        let old_tree = parse_outliner("pages/t.md", true, src);
        let at = old_tree.blocks[1].byte_range.start.0 as usize;
        let edit = TextEdit {
            range: ByteOffset(at as u64)..ByteOffset(at as u64),
            replacement: "x".to_owned(),
        };
        let mut next = src.to_string();
        next.insert(at, 'x');
        let new_tree = parse_outliner("pages/t.md", true, &next);
        if let Some(i) = remap_block_index_after_edit(&old_tree, 1, &edit, &new_tree) {
            let b = &new_tree.blocks[i];
            let body = &next[b.content_range.start.0 as usize..b.content_range.end.0 as usize];
            assert!(body.contains('B'), "mapped to a wrong block {i}: {next:?}");
        }
    }

    #[test]
    fn remap_block_index_shifts_drops_and_reindents() {
        let src = "- Parent\n  - PChild\n- Target\n  - TChild\n- Last\n";
        let old_tree = parse_outliner("pages/fold.md", true, src);
        let collapsed = std::collections::BTreeSet::from([2usize]);

        // Delete the Parent subtree before Target. Target shifts to index 0.
        let delete =
            delete_subtree_edit(&old_tree, 0).unwrap_or_else(|| panic!("expected delete edit"));
        let mut deleted = src.to_owned();
        deleted.replace_range(
            delete.range.start.0 as usize..delete.range.end.0 as usize,
            &delete.replacement,
        );
        let new_tree = parse_outliner("pages/fold.md", true, &deleted);
        let mapped = remap_block_indices_after_edit(&old_tree, &collapsed, &delete, &new_tree);
        assert_eq!(mapped, std::collections::BTreeSet::from([0usize]));

        // Delete the collapsed Target subtree itself. The fold drops.
        let drop =
            delete_subtree_edit(&old_tree, 2).unwrap_or_else(|| panic!("expected delete edit"));
        let mut dropped = src.to_owned();
        dropped.replace_range(
            drop.range.start.0 as usize..drop.range.end.0 as usize,
            &drop.replacement,
        );
        let drop_tree = parse_outliner("pages/fold.md", true, &dropped);
        let after_drop = remap_block_indices_after_edit(&old_tree, &collapsed, &drop, &drop_tree);
        assert!(after_drop.is_empty());

        // Indent the Target subtree. The fold keeps its block by rank in the span.
        let indent = indent_subtree_edit(src, &old_tree, 2)
            .unwrap_or_else(|| panic!("expected indent edit"));
        let mut indented = src.to_owned();
        indented.replace_range(
            indent.range.start.0 as usize..indent.range.end.0 as usize,
            &indent.replacement,
        );
        let indent_tree = parse_outliner("pages/fold.md", true, &indented);
        let after_indent =
            remap_block_indices_after_edit(&old_tree, &collapsed, &indent, &indent_tree);
        assert_eq!(after_indent, std::collections::BTreeSet::from([2usize]));
    }

    #[test]
    fn logbook_clock_uuid_org_and_wikilink_rename_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        // Deterministic UUID v4 shape.
        let u1 = generate_deterministic_block_uuid("pages/demo.md", 0, 42);
        let u2 = generate_deterministic_block_uuid("pages/demo.md", 0, 42);
        let u3 = generate_deterministic_block_uuid("pages/demo.md", 1, 42);
        assert_eq!(u1, u2);
        assert_ne!(u1, u3);
        assert_eq!(u1.len(), 36);
        assert_eq!(u1.as_bytes().get(14), Some(&b'4'));

        // Markdown LOGBOOK start, running parse, stop, and second cycle accumulation.
        let md = "- TODO Ship parser\n";
        let tree = parse_outliner("pages/demo.md", true, md);
        let t0 = 1_767_000_000i64;
        let start_edit = toggle_block_clock_edit(md, &tree, 0, t0).ok_or("start edit")?;
        let mut s1 = md.to_owned();
        s1.replace_range(
            start_edit.range.start.0 as usize..start_edit.range.end.0 as usize,
            &start_edit.replacement,
        );
        assert!(s1.contains(":LOGBOOK:"));
        let tree1 = parse_outliner("pages/demo.md", true, &s1);
        let lb1 = parse_block_logbook(&s1, tree1.blocks.first().ok_or("b0")?);
        assert!(lb1.active_clock_start.is_some());
        assert_eq!(lb1.completed_entries, 0);

        let stop_edit = toggle_block_clock_edit(&s1, &tree1, 0, t0 + 90).ok_or("stop edit")?;
        let mut s2 = s1.clone();
        s2.replace_range(
            stop_edit.range.start.0 as usize..stop_edit.range.end.0 as usize,
            &stop_edit.replacement,
        );
        assert!(s2.contains("--["));
        assert!(s2.contains("=> 00:01:30"));
        let tree2 = parse_outliner("pages/demo.md", true, &s2);
        let lb2 = parse_block_logbook(&s2, tree2.blocks.first().ok_or("b0")?);
        assert!(lb2.active_clock_start.is_none());
        assert_eq!(lb2.completed_entries, 1);
        assert_eq!(lb2.total_seconds, 90);
        assert_eq!(format_logbook_duration(lb2.total_seconds), "00:01:30");

        // Second cycle reuses existing :LOGBOOK: drawer and accumulates duration.
        let start2 = toggle_block_clock_edit(&s2, &tree2, 0, t0 + 100).ok_or("start2")?;
        let mut s3 = s2.clone();
        s3.replace_range(
            start2.range.start.0 as usize..start2.range.end.0 as usize,
            &start2.replacement,
        );
        assert_eq!(s3.matches(":LOGBOOK:").count(), 1);
        let tree3 = parse_outliner("pages/demo.md", true, &s3);
        let stop2 = toggle_block_clock_edit(&s3, &tree3, 0, t0 + 160).ok_or("stop2")?;
        let mut s4 = s3.clone();
        s4.replace_range(
            stop2.range.start.0 as usize..stop2.range.end.0 as usize,
            &stop2.replacement,
        );
        let tree4 = parse_outliner("pages/demo.md", true, &s4);
        let lb4 = parse_block_logbook(&s4, tree4.blocks.first().ok_or("b0")?);
        assert_eq!(lb4.completed_entries, 2);
        assert_eq!(lb4.total_seconds, 150);

        // Org :PROPERTIES: drawer :ID: insertion and idempotence.
        let org = "* TODO Org task\n";
        let org_tree = parse_outliner("pages/demo.org", true, org);
        let org_edit = ensure_block_uuid_edit(org, &org_tree, 0, &u1).ok_or("org uuid edit")?;
        let mut org_s = org.to_owned();
        org_s.replace_range(
            org_edit.range.start.0 as usize..org_edit.range.end.0 as usize,
            &org_edit.replacement,
        );
        assert!(org_s.contains(":PROPERTIES:\n:ID: "));
        let org_tree2 = parse_outliner("pages/demo.org", true, &org_s);
        assert!(ensure_block_uuid_edit(&org_s, &org_tree2, 0, &u3).is_none());

        // Org existing drawer without :ID: inserts before :END:.
        let org_existing = "* Heading\n:PROPERTIES:\n:collapsed: true\n:END:\n";
        let oe_tree = parse_outliner("pages/demo.org", true, org_existing);
        let oe_edit = ensure_block_uuid_edit(org_existing, &oe_tree, 0, &u1).ok_or("oe edit")?;
        let mut oe_s = org_existing.to_owned();
        oe_s.replace_range(
            oe_edit.range.start.0 as usize..oe_edit.range.end.0 as usize,
            &oe_edit.replacement,
        );
        assert!(oe_s.contains(&format!(":collapsed: true\n:ID: {u1}\n:END:\n")));

        // Wikilink rename skips inline code and fenced code blocks.
        let doc = "- See [[OldPage]] and [[oldpage][alias]]\n- Keep `[[OldPage]]`\n```\n[[OldPage]]\n```\n";
        let ren = rename_page_wikilinks_edit(doc, "OldPage", "NewPage").ok_or("rename edit")?;
        assert_eq!(
            ren.replacement,
            "- See [[NewPage]] and [[NewPage][alias]]\n- Keep `[[OldPage]]`\n```\n[[OldPage]]\n```\n"
        );
        assert!(rename_page_wikilinks_edit(doc, "OldPage", "oldpage").is_none());
        assert!(rename_page_wikilinks_edit(doc, "Missing", "NewPage").is_none());
        Ok(())
    }

    #[test]
    fn adr0034_outliner_slug_rejects_fillers_and_separators() {
        for bad in [
            "a\u{3164}b",
            "a\u{FFA0}b",
            "a\u{180E}b",
            "a\u{2028}b",
            "a\u{E0001}b",
        ] {
            assert_eq!(
                normalize_page_slug(bad),
                Err(OutlinerError::InvalidSlugChars),
                "expected InvalidSlugChars for {bad:?}"
            );
        }
    }

    #[test]
    fn planning_dates_properties_and_callouts_roundtrip_md_and_org()
    -> Result<(), Box<dyn std::error::Error>> {
        let apply = |src: &str, edit: TextEdit| {
            let mut out = src.to_owned();
            out.replace_range(
                edit.range.start.0 as usize..edit.range.end.0 as usize,
                &edit.replacement,
            );
            out
        };

        // Invalid calendar date and invalid repeater rejected.
        let md = "- TODO Release notes\n";
        let tree = parse_outliner("pages/rel.md", true, md);
        assert!(
            set_block_planning_edit(
                md,
                &tree,
                0,
                PlanningKind::Scheduled,
                Some("2026-02-30"),
                None
            )
            .is_none()
        );
        assert!(
            set_block_planning_edit(
                md,
                &tree,
                0,
                PlanningKind::Scheduled,
                Some("2026-12-30"),
                Some("1w")
            )
            .is_none()
        );

        // Markdown SCHEDULED set -> update -> clear.
        let e1 = set_block_planning_edit(
            md,
            &tree,
            0,
            PlanningKind::Scheduled,
            Some("2026-12-30"),
            Some("+1w"),
        )
        .ok_or("sched set")?;
        let s1 = apply(md, e1);
        assert_eq!(
            s1,
            "- TODO Release notes\n  SCHEDULED: <2026-12-30 Wed +1w>\n"
        );

        let t1 = parse_outliner("pages/rel.md", true, &s1);
        let e2 = set_block_planning_edit(
            &s1,
            &t1,
            0,
            PlanningKind::Scheduled,
            Some("2027-01-06"),
            None,
        )
        .ok_or("sched update")?;
        let s2 = apply(&s1, e2);
        assert_eq!(s2, "- TODO Release notes\n  SCHEDULED: <2027-01-06 Wed>\n");

        let t2 = parse_outliner("pages/rel.md", true, &s2);
        let e3 = set_block_planning_edit(&s2, &t2, 0, PlanningKind::Scheduled, None, None)
            .ok_or("sched clear")?;
        let s3 = apply(&s2, e3);
        assert_eq!(s3, md);

        // Org DEADLINE set and clear.
        let org = "* TODO Org deadline\n";
        let ot = parse_outliner("pages/rel.org", true, org);
        let oe = set_block_planning_edit(
            org,
            &ot,
            0,
            PlanningKind::Deadline,
            Some("2026-12-31"),
            Some("++1m"),
        )
        .ok_or("org deadline")?;
        let os1 = apply(org, oe);
        assert_eq!(
            os1,
            "* TODO Org deadline\nDEADLINE: <2026-12-31 Thu ++1m>\n"
        );
        let ot1 = parse_outliner("pages/rel.org", true, &os1);
        let oe2 = set_block_planning_edit(&os1, &ot1, 0, PlanningKind::Deadline, None, None)
            .ok_or("org clear")?;
        assert_eq!(apply(&os1, oe2), org);

        // Markdown property upsert -> update -> delete.
        assert!(set_block_property_edit(md, &tree, 0, "1bad", Some("v")).is_none());
        let p1 = set_block_property_edit(md, &tree, 0, "owner", Some("sarvex")).ok_or("p1")?;
        let pm1 = apply(md, p1);
        assert_eq!(pm1, "- TODO Release notes\n  owner:: sarvex\n");
        let pmt1 = parse_outliner("pages/rel.md", true, &pm1);
        let p2 = set_block_property_edit(&pm1, &pmt1, 0, "owner", Some("team")).ok_or("p2")?;
        let pm2 = apply(&pm1, p2);
        assert_eq!(pm2, "- TODO Release notes\n  owner:: team\n");
        let pmt2 = parse_outliner("pages/rel.md", true, &pm2);
        let p3 = set_block_property_edit(&pm2, &pmt2, 0, "owner", None).ok_or("p3")?;
        assert_eq!(apply(&pm2, p3), md);

        // Org property upsert into new drawer -> update -> delete.
        let op1 = set_block_property_edit(org, &ot, 0, "effort", Some("2h")).ok_or("op1")?;
        let os_p1 = apply(org, op1);
        assert_eq!(
            os_p1,
            "* TODO Org deadline\n:PROPERTIES:\n:effort: 2h\n:END:\n"
        );
        let opt1 = parse_outliner("pages/rel.org", true, &os_p1);
        let op2 = set_block_property_edit(&os_p1, &opt1, 0, "effort", Some("4h")).ok_or("op2")?;
        let os_p2 = apply(&os_p1, op2);
        assert!(os_p2.contains(":effort: 4h\n"));
        let opt2 = parse_outliner("pages/rel.org", true, &os_p2);
        let op3 = set_block_property_edit(&os_p2, &opt2, 0, "effort", None).ok_or("op3")?;
        assert!(!apply(&os_p2, op3).contains(":effort:"));

        // Callout admonitions.
        let callouts = "- #+BEGIN_TIP\n  Use pure Rust\n  #+END_TIP\n- #+BEGIN_WARNING\n  Check CAS\n  #+END_WARNING\n- #+BEGIN_QUOTE\n  Keep it simple\n  #+END_QUOTE\n";
        let ct = parse_outliner("pages/c.md", true, callouts);
        let c0 = parse_block_callout(callouts, ct.blocks.first().ok_or("c0")?).ok_or("tip")?;
        assert_eq!(c0.kind, CalloutKind::Tip);
        assert_eq!(c0.body, "Use pure Rust");
        let c1 = parse_block_callout(callouts, ct.blocks.get(1).ok_or("c1")?).ok_or("warn")?;
        assert_eq!(c1.kind, CalloutKind::Warning);
        assert_eq!(c1.body, "Check CAS");
        let c2 = parse_block_callout(callouts, ct.blocks.get(2).ok_or("c2")?).ok_or("quote")?;
        assert_eq!(c2.kind, CalloutKind::Quote);
        assert_eq!(c2.body, "Keep it simple");
        Ok(())
    }

    #[test]
    fn planning_and_property_edits_guard_utf8_boundaries_and_invisible_chars()
    -> Result<(), &'static str> {
        let apply = |src: &str, edit: TextEdit| -> String {
            let mut out = src.to_owned();
            out.replace_range(
                (edit.range.start.0 as usize)..(edit.range.end.0 as usize),
                &edit.replacement,
            );
            out
        };

        // Multi-byte UTF-8 Org property drawer must not panic and :effort::nested must not collide.
        let org = "* TODO Task\n:PROPERTIES:\n:日本語: 値\n:effort::nested foo\n:END:\n";
        let ot = parse_outliner("pages/u.org", true, org);
        let ins_a = set_block_property_edit(org, &ot, 0, "a", Some("1")).ok_or("ins a")?;
        let org_a = apply(org, ins_a);
        assert!(org_a.contains(":日本語: 値\n"));
        assert!(org_a.contains(":effort::nested foo\n"));
        assert!(org_a.contains(":a: 1\n"));

        let ot_a = parse_outliner("pages/u.org", true, &org_a);
        let ins_eff =
            set_block_property_edit(&org_a, &ot_a, 0, "effort", Some("2h")).ok_or("ins eff")?;
        let org_eff = apply(&org_a, ins_eff);
        assert!(org_eff.contains(":effort::nested foo\n"));
        assert!(org_eff.contains(":effort: 2h\n"));

        let ot_eff = parse_outliner("pages/u.org", true, &org_eff);
        let del_eff = set_block_property_edit(&org_eff, &ot_eff, 0, "effort", None).ok_or("del")?;
        let org_del = apply(&org_eff, del_eff);
        assert!(org_del.contains(":effort::nested foo\n"));
        assert!(!org_del.contains(":effort: 2h\n"));

        // Reject invisible / control chars in property key and value.
        let md = "- TODO Notes\n";
        let mt = parse_outliner("pages/u.md", true, md);
        for bad in ["a\u{202e}b", "a\u{200b}b", "a\x1bb", "a\0b", "a\nb", "a\tb"] {
            assert!(
                set_block_property_edit(md, &mt, 0, bad, Some("ok")).is_none(),
                "expected key rejection for {bad:?}"
            );
            assert!(
                set_block_property_edit(md, &mt, 0, "owner", Some(bad)).is_none(),
                "expected value rejection for {bad:?}"
            );
        }

        // Reject invisible / control chars in planning date and repeater.
        for bad in [
            "2026-12-30\u{202e}",
            "2026-12-30\u{200b}",
            "2026-12-30\x1b",
            "2026-12-30\0",
            "2026-12-30\n",
            "2026-12-30\t",
        ] {
            assert!(
                set_block_planning_edit(md, &mt, 0, PlanningKind::Scheduled, Some(bad), None)
                    .is_none(),
                "expected date rejection for {bad:?}"
            );
        }
        for bad in [
            "+1w\u{202e}",
            "+1w\u{200b}",
            "+1w\x1b",
            "+1w\0",
            "+1w\n",
            "+1w\t",
        ] {
            assert!(
                set_block_planning_edit(
                    md,
                    &mt,
                    0,
                    PlanningKind::Scheduled,
                    Some("2026-12-30"),
                    Some(bad),
                )
                .is_none(),
                "expected repeater rejection for {bad:?}"
            );
        }

        // Planning keyword boundary check: do not corrupt UNSCHEDULED: or MY_DEADLINE:.
        let prefixed =
            "- TODO Boundary\n  UNSCHEDULED: <2026-01-01 Thu>\n  MY_DEADLINE: <2026-01-01 Thu>\n";
        let pt = parse_outliner("pages/b.md", true, prefixed);
        let e_sched = set_block_planning_edit(
            prefixed,
            &pt,
            0,
            PlanningKind::Scheduled,
            Some("2026-12-30"),
            None,
        )
        .ok_or("sched boundary set")?;
        let p_sched = apply(prefixed, e_sched);
        assert!(p_sched.contains("UNSCHEDULED: <2026-01-01 Thu>\n"));
        assert!(p_sched.contains("SCHEDULED: <2026-12-30 Wed>\n"));

        let pt2 = parse_outliner("pages/b.md", true, &p_sched);
        let e_clear_sched =
            set_block_planning_edit(&p_sched, &pt2, 0, PlanningKind::Scheduled, None, None)
                .ok_or("sched boundary clear")?;
        let p_cleared = apply(&p_sched, e_clear_sched);
        assert_eq!(p_cleared, prefixed);

        let pt3 = parse_outliner("pages/b.md", true, &p_cleared);
        let e_dl = set_block_planning_edit(
            &p_cleared,
            &pt3,
            0,
            PlanningKind::Deadline,
            Some("2026-12-31"),
            None,
        )
        .ok_or("deadline boundary set")?;
        let p_dl = apply(&p_cleared, e_dl);
        assert!(p_dl.contains("MY_DEADLINE: <2026-01-01 Thu>\n"));
        assert!(p_dl.contains("DEADLINE: <2026-12-31 Thu>\n"));
        assert!(
            set_block_planning_edit(&p_cleared, &pt3, 0, PlanningKind::Scheduled, None, None)
                .is_none()
        );
        assert!(
            set_block_planning_edit(&p_cleared, &pt3, 0, PlanningKind::Deadline, None, None)
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn math_spans_and_page_property_edits_roundtrip_and_guard_currency() -> Result<(), String> {
        let apply = |src: &str, edit: TextEdit| {
            let mut out = src.to_owned();
            out.replace_range(
                edit.range.start.0 as usize..edit.range.end.0 as usize,
                &edit.replacement,
            );
            out
        };

        // Math parsing + currency guards + inline code precedence.
        let math_md = "- Formula $x^2 + y^2 = z^2$ and $$E = mc^2$$ cost $100 or $10-$20 and $5 + $6 and `$a$`\n";
        let mt = parse_outliner("pages/math.md", true, math_md);
        let spans = &mt.blocks.first().ok_or("math block")?.spans;
        assert!(spans.contains(&InlineSpan::Math("x^2 + y^2 = z^2".to_owned())));
        assert!(spans.contains(&InlineSpan::DisplayMath("E = mc^2".to_owned())));
        assert!(spans.contains(&InlineSpan::Code("$a$".to_owned())));
        assert!(!spans.iter().any(|s| {
            matches!(s, InlineSpan::Math(inner) if inner.contains("100") || inner.contains("10-") || inner.contains("5 +"))
        }));

        // Mention auto-linking must skip inline and display math spans.
        let mention_md = "- Keep $alpha$ and $$alpha$$ but link alpha\n";
        let mention_tree = parse_outliner("pages/m.md", true, mention_md);
        let m_edit = link_unlinked_mention_in_block_edit(mention_md, &mention_tree, 0, "alpha")
            .ok_or("mention edit")?;
        assert_eq!(
            apply(mention_md, m_edit),
            "- Keep $alpha$ and $$alpha$$ but link [[alpha]]\n"
        );

        // Markdown page properties upsert, update, delete, and reject invalid input.
        let md = "- Body block\n";
        let tree = parse_outliner("pages/p.md", true, md);
        assert!(set_page_property_edit(md, &tree, "1bad", Some("x")).is_none());
        assert!(set_page_property_edit(md, &tree, "alias", Some("a\nb")).is_none());
        let e1 = set_page_property_edit(md, &tree, "alias", Some("mvp")).ok_or("md upsert")?;
        let s1 = apply(md, e1);
        assert_eq!(s1, "alias:: mvp\n- Body block\n");
        let t1 = parse_outliner("pages/p.md", true, &s1);
        let e2 = set_page_property_edit(&s1, &t1, "tags", Some("rust, logseq")).ok_or("md tags")?;
        let s2 = apply(&s1, e2);
        assert_eq!(s2, "alias:: mvp\ntags:: rust, logseq\n- Body block\n");
        let t2 = parse_outliner("pages/p.md", true, &s2);
        assert_eq!(t2.page_properties.len(), 2);
        let e3 = set_page_property_edit(&s2, &t2, "alias", Some("v1")).ok_or("md update")?;
        let s3 = apply(&s2, e3);
        assert_eq!(s3, "alias:: v1\ntags:: rust, logseq\n- Body block\n");
        let t3 = parse_outliner("pages/p.md", true, &s3);
        let e4 = set_page_property_edit(&s3, &t3, "alias", None).ok_or("md delete")?;
        assert_eq!(apply(&s3, e4), "tags:: rust, logseq\n- Body block\n");

        // Org page properties upsert, update, delete, and generic #+KEY: parsing.
        let org = "* Heading\n";
        let ot = parse_outliner("pages/p.org", true, org);
        let oe1 =
            set_page_property_edit(org, &ot, "title", Some("Math Guide")).ok_or("org title")?;
        let os1 = apply(org, oe1);
        assert_eq!(os1, "#+TITLE: Math Guide\n* Heading\n");
        let ot1 = parse_outliner("pages/p.org", true, &os1);
        let oe2 =
            set_page_property_edit(&os1, &ot1, "tags", Some("rust, math")).ok_or("org filetags")?;
        let os2 = apply(&os1, oe2);
        assert_eq!(
            os2,
            "#+TITLE: Math Guide\n#+FILETAGS: :rust:math:\n* Heading\n"
        );
        let ot2 = parse_outliner("pages/p.org", true, &os2);
        let oe3 = set_page_property_edit(&os2, &ot2, "icon", Some("sigma")).ok_or("org icon")?;
        let os3 = apply(&os2, oe3);
        assert_eq!(
            os3,
            "#+TITLE: Math Guide\n#+FILETAGS: :rust:math:\n#+ICON: sigma\n* Heading\n"
        );
        let ot3 = parse_outliner("pages/p.org", true, &os3);
        assert!(
            ot3.page_properties
                .iter()
                .any(|p| p.key == "icon" && p.value == "sigma")
        );
        assert!(
            ot3.page_properties
                .iter()
                .any(|p| p.key == "tags" && p.value == "rust, math")
        );
        let oe4 = set_page_property_edit(&os3, &ot3, "icon", None).ok_or("org del icon")?;
        assert_eq!(
            apply(&os3, oe4),
            "#+TITLE: Math Guide\n#+FILETAGS: :rust:math:\n* Heading\n"
        );

        // Escaped-backslash math delimiters: even backslashes open/close, odd backslashes escape.
        let esc_md = r"- Line $a\\$ and \\$x$ and \$10$ and \$$y$$";
        let et = parse_outliner("pages/esc.md", true, esc_md);
        let espans = &et.blocks.first().ok_or("esc block")?.spans;
        assert!(espans.contains(&InlineSpan::Math(r"a\\".to_owned())));
        assert!(espans.contains(&InlineSpan::Math("x".to_owned())));
        assert!(!espans.contains(&InlineSpan::Math("10".to_owned())));
        assert!(!espans.contains(&InlineSpan::DisplayMath("y".to_owned())));

        // Escaped $$ inside display math must not close early.
        let d_md = r"- Eq $$a\$$b$$";
        let dt = parse_outliner("pages/disp.md", true, d_md);
        let dspans = &dt.blocks.first().ok_or("disp block")?.spans;
        assert!(dspans.contains(&InlineSpan::DisplayMath(r"a\$$b".to_owned())));

        // Page property edits reject control/ANSI/BiDi/NUL chars before trim.
        assert!(set_page_property_edit(md, &tree, "alias", Some("\x1b[31mred")).is_none());
        assert!(set_page_property_edit(md, &tree, "alias", Some("val\u{202e}x")).is_none());
        assert!(set_page_property_edit(md, &tree, "alias", Some("a\0b")).is_none());
        assert!(set_page_property_edit(md, &tree, "title\x07", Some("ok")).is_none());
        Ok(())
    }

    #[test]
    fn macros_video_and_renderer_parse_expand_single_pass_and_reject_unsafe() -> Result<(), String>
    {
        let md = "- Watch {{video https://sharbh.dev/demo.mp4}} and {{video javascript:alert(1)}} {{renderer :toc}} {{badge MVP, Ready}} {{loop}}\n";
        let tree = parse_outliner("pages/macros.md", true, md);
        let spans = &tree.blocks.first().ok_or("macro block")?.spans;
        assert!(spans.contains(&InlineSpan::Video("https://sharbh.dev/demo.mp4".to_owned())));
        assert!(
            !spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Video(u) if u.contains("javascript:")))
        );
        assert!(spans.contains(&InlineSpan::Renderer(":toc".to_owned())));
        assert!(spans.contains(&InlineSpan::Macro {
            name: "badge".to_owned(),
            args: vec!["MVP".to_owned(), "Ready".to_owned()],
        }));

        let toml = "[outliner.macros]\nbadge = \"[$1] $2\"\nloop = \"{{loop}}\"\nbad = \"<script>alert(1)</script>\"\nvideo = \"shadowed\"\n";
        let macros = parse_outliner_macros_toml(toml);
        assert_eq!(macros.len(), 2);
        assert_eq!(
            expand_outliner_macro("badge", &["MVP".to_owned(), "Ready".to_owned()], &macros),
            Some("[MVP] Ready".to_owned())
        );
        assert_eq!(
            expand_outliner_macro("loop", &[], &macros),
            Some("{{loop}}".to_owned())
        );
        assert!(!is_valid_macro_name("video"));
        assert!(!is_safe_macro_template("javascript:alert(1)"));
        assert!(!is_safe_macro_template("<img src=x>"));
        Ok(())
    }

    #[test]
    fn vault_asset_images_parse_safely_in_md_and_org_and_reject_svg_remote_traversal() {
        assert_eq!(
            normalize_vault_asset_rel_path("../assets/ui.png").as_deref(),
            Some("assets/ui.png")
        );
        assert_eq!(
            normalize_vault_asset_rel_path("file:./assets/pic-1.webp").as_deref(),
            Some("assets/pic-1.webp")
        );
        assert_eq!(
            normalize_vault_asset_rel_path("assets/photo.JPEG").as_deref(),
            Some("assets/photo.JPEG")
        );
        for bad in [
            "assets/evil.svg",
            "assets/evil.svgz",
            "https://example.com/a.png",
            "../../etc/passwd.png",
            "assets/.hidden.png",
            "assets/sub/a.png",
            "assets/a.png\u{202e}",
            "assets/a.html",
        ] {
            assert!(
                normalize_vault_asset_rel_path(bad).is_none(),
                "expected reject for {bad}"
            );
        }

        let md = "- ![UI](../assets/ui.png) ![Bad](../assets/evil.svg) ![Remote](https://example.com/x.png)\n";
        let md_tree = parse_outliner("pages/a.md", true, md);
        let md_spans = &md_tree.blocks[0].spans;
        assert!(md_spans.contains(&InlineSpan::Image {
            alt: "UI".to_owned(),
            path: "assets/ui.png".to_owned(),
        }));
        assert_eq!(
            md_spans
                .iter()
                .filter(|s| matches!(s, InlineSpan::Image { .. }))
                .count(),
            1
        );

        let org = "* Heading\n  [[file:../assets/ui.png][Diagram]] [[../assets/evil.svg]]\n";
        let org_tree = parse_org_outliner(org);
        assert!(org_tree.blocks[0].spans.contains(&InlineSpan::Image {
            alt: "Diagram".to_owned(),
            path: "assets/ui.png".to_owned(),
        }));
        assert_eq!(
            org_tree.blocks[0]
                .spans
                .iter()
                .filter(|s| matches!(s, InlineSpan::Image { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn insert_child_block_and_ancestor_chain_work_for_md_and_org() {
        let md = "- Root\n  - Child\n    - Grand\n- Sibling\n";
        let md_tree = parse_outliner("pages/z.md", true, md);
        assert_eq!(block_ancestor_chain(&md_tree, 2), vec![0, 1, 2]);
        assert!(block_ancestor_chain(&md_tree, 99).is_empty());
        assert!(insert_child_block_edit(md, &md_tree, 0, "bad\nline").is_none());
        assert!(insert_child_block_edit(md, &md_tree, 0, "bad\u{202e}").is_none());
        let md_edit = insert_child_block_edit(md, &md_tree, 0, "Added")
            .unwrap_or_else(|| panic!("expected md child edit"));
        let mut md_out = md.to_owned();
        md_out.replace_range(
            md_edit.range.start.0 as usize..md_edit.range.end.0 as usize,
            &md_edit.replacement,
        );
        assert_eq!(
            md_out,
            "- Root\n  - Child\n    - Grand\n  - Added\n- Sibling\n"
        );

        let org = "* Root\n** Child\n* Sibling\n";
        let org_tree = parse_org_outliner(org);
        assert_eq!(block_ancestor_chain(&org_tree, 1), vec![0, 1]);
        let org_edit = insert_child_block_edit(org, &org_tree, 0, "Added")
            .unwrap_or_else(|| panic!("expected org child edit"));
        let mut org_out = org.to_owned();
        org_out.replace_range(
            org_edit.range.start.0 as usize..org_edit.range.end.0 as usize,
            &org_edit.replacement,
        );
        assert_eq!(org_out, "* Root\n** Child\n** Added\n* Sibling\n");
    }

    #[test]
    fn export_clean_outliner_strips_drawers_and_props_supports_zoom_and_org_src() {
        let md = "title:: Export Test\n- **Parent**\n  id:: 11111111-2222-3333-4444-555555555555\n  collapsed:: true\n  :LOGBOOK:\n  CLOCK: [2026-12-30 Wed 10:00:00]--[2026-12-30 Wed 10:15:00] => 00:15:00\n  :END:\n  - Child note\n- Sibling\n";
        let full_md = export_clean_outliner("pages/e.md", md, None, CleanExportFormat::Markdown);
        assert!(full_md.starts_with("# Export Test\n\n"));
        assert!(full_md.contains("- **Parent**\n"));
        assert!(full_md.contains("  - Child note\n"));
        assert!(full_md.contains("- Sibling\n"));
        assert!(!full_md.contains("id::"));
        assert!(!full_md.contains("collapsed::"));
        assert!(!full_md.contains(":LOGBOOK:"));

        let zoomed_txt =
            export_clean_outliner("pages/e.md", md, Some(0), CleanExportFormat::PlainText);
        assert!(zoomed_txt.contains("- Parent\n"));
        assert!(!zoomed_txt.contains("**Parent**"));
        assert!(zoomed_txt.contains("  - Child note\n"));
        assert!(!zoomed_txt.contains("Sibling"));

        let org =
            "* Code\n:PROPERTIES:\n:ID: abc\n:END:\n#+BEGIN_SRC rust\nfn main() {}\n#+END_SRC\n";
        let org_md = export_clean_outliner("pages/c.org", org, None, CleanExportFormat::Markdown);
        assert!(org_md.contains("```rust\n"));
        assert!(org_md.contains("fn main() {}\n"));
        assert!(org_md.contains("```\n"));
        assert!(!org_md.contains(":PROPERTIES:"));
        assert!(!org_md.contains("#+BEGIN_SRC"));
    }

    #[test]
    fn resolve_vault_transclusions_handles_refs_embeds_aliases_cycles_and_secrets() {
        let mut vault = std::collections::BTreeMap::new();
        vault.insert(
            "pages/target.md".to_owned(),
            "alias:: tgt-alias\n- **Shared** insight\n  id:: u-shared\n  :LOGBOOK:\n  CLOCK: [2026-12-30 Wed 10:00:00]--[2026-12-30 Wed 10:05:00] => 00:05:00\n  :END:\n  - Nested detail\n".to_owned(),
        );
        vault.insert(
            "pages/a.md".to_owned(),
            "- Alpha calls ((u-b))\n  id:: u-a\n".to_owned(),
        );
        vault.insert(
            "pages/b.md".to_owned(),
            "- Beta calls ((u-a))\n  id:: u-b\n".to_owned(),
        );
        vault.insert(
            "pages/diamond_left.md".to_owned(),
            "- Left ((u-leaf))\n  id:: u-left\n".to_owned(),
        );
        vault.insert(
            "pages/diamond_right.md".to_owned(),
            "- Right ((u-leaf))\n  id:: u-right\n".to_owned(),
        );
        vault.insert(
            "pages/diamond_leaf.md".to_owned(),
            "- LeafValue\n  id:: u-leaf\n".to_owned(),
        );
        vault.insert(
            "pages/secret.md".to_owned(),
            "- Token ghp_1234567890abcdef1234567890abcdef1234\n  id:: u-sec\n".to_owned(),
        );
        let host = "- Ref ((u-shared))\n- Emb {{embed ((u-shared))}}\n- Page {{embed [[tgt-alias]]}}\n- Cyc ((u-a))\n- D1 ((u-left)) and ((u-right))\n- Sec ((u-sec))\n";
        vault.insert("pages/host.md".to_owned(), host.to_owned());
        let tree = parse_outliner("pages/host.md", true, host);
        let resolved = resolve_vault_transclusions(
            &tree,
            "pages/host.md",
            &vault,
            MAX_TRANSCLUSION_DEPTH,
            |s| s.contains("ghp_"),
        );

        let b_ref = resolved.get(&transclusion_block_key("u-shared"));
        assert_eq!(b_ref.map(|t| t.text.as_str()), Some("Shared insight"));
        assert_eq!(b_ref.map(|t| t.block_idx), Some(Some(0)));

        let b_emb = resolved.get(&transclusion_embed_block_key("u-shared"));
        assert!(b_emb.is_some_and(|t| {
            t.text.contains("Shared insight")
                && t.text.contains("Nested detail")
                && !t.text.contains(":LOGBOOK:")
                && !t.text.contains("id::")
        }));

        let p_emb = resolved.get(&transclusion_page_key("tgt-alias"));
        assert!(p_emb.is_some_and(|t| {
            t.rel_path == "pages/target.md"
                && t.text.contains("Shared insight")
                && t.text.contains("Nested detail")
        }));

        let cyc = resolved.get(&transclusion_block_key("u-a"));
        assert!(cyc.is_some_and(|t| t.text.contains(TRANSCLUSION_CYCLE_OR_DEPTH)));

        let dl = resolved.get(&transclusion_block_key("u-left"));
        let dr = resolved.get(&transclusion_block_key("u-right"));
        assert!(dl.is_some_and(|t| t.text.contains("LeafValue")));
        assert!(dr.is_some_and(|t| t.text.contains("LeafValue")));

        let sec = resolved.get(&transclusion_block_key("u-sec"));
        assert!(sec.is_some_and(|t| {
            t.secret_redacted && t.text == TRANSCLUSION_SECRET_REDACTED && !t.text.contains("ghp_")
        }));
    }

    #[test]
    fn query_table_config_parses_logseq_properties_sorts_and_formats_markdown() {
        let doc = "- {{query (task TODO)}}\n  query-table:: true\n  query-properties:: [:page :priority :due :block]\n  query-sort-by:: priority\n  query-sort-desc:: false\n";
        let tree = parse_outliner("pages/q.md", true, doc);
        let cfg = parse_query_table_config(&tree.blocks[0]);
        assert!(cfg.enabled);
        assert_eq!(
            cfg.columns,
            vec![
                QueryTableColumn::Page,
                QueryTableColumn::Priority,
                QueryTableColumn::Due,
                QueryTableColumn::Block
            ]
        );
        assert_eq!(cfg.sort_by, Some(QueryTableColumn::Priority));
        assert!(!cfg.sort_desc);
        assert_eq!(format_epoch_ns_ymd(1_798_588_800_000_000_000), "2026-12-30");

        let rows = vec![
            srx_proto::GraphQueryRow {
                slug: "beta".to_owned(),
                rel_path: "pages/beta.md".to_owned(),
                ord: 1,
                body_redacted: "Task | pipe".to_owned(),
                task_state: Some("TODO".to_owned()),
                priority: None,
                due_ns: None,
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
            srx_proto::GraphQueryRow {
                slug: "alpha".to_owned(),
                rel_path: "pages/alpha.md".to_owned(),
                ord: 0,
                body_redacted: "High prio".to_owned(),
                task_state: Some("TODO".to_owned()),
                priority: Some(1),
                due_ns: Some(1_798_588_800_000_000_000),
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
            srx_proto::GraphQueryRow {
                slug: "gamma".to_owned(),
                rel_path: "pages/gamma.md".to_owned(),
                ord: 2,
                body_redacted: "Med prio".to_owned(),
                task_state: Some("DOING".to_owned()),
                priority: Some(2),
                due_ns: None,
                trust_rank: srx_proto::TrustRank::RepoUnverified,
            },
        ];
        let asc = project_query_table(&rows, &cfg);
        assert_eq!(asc.rows[0].slug, "alpha");
        assert_eq!(asc.rows[1].slug, "gamma");
        assert_eq!(asc.rows[2].slug, "beta");
        assert_eq!(asc.rows[0].cells[1], "[#A]");
        assert_eq!(asc.rows[0].cells[2], "2026-12-30");
        let md = format_query_table_markdown(&asc);
        assert!(md.contains("| Page | Priority | Due | Block |\n"));
        assert!(md.contains("Task \\| pipe"));

        let mut desc_cfg = cfg;
        desc_cfg.sort_desc = true;
        let desc = project_query_table(&rows, &desc_cfg);
        assert_eq!(desc.rows[0].slug, "beta");
        assert_eq!(desc.rows[2].slug, "alpha");
    }

    #[test]
    fn vault_alias_resolution_and_unlinked_alias_mentions_skip_code_links_and_secrets() {
        let mut vault = std::collections::BTreeMap::new();
        vault.insert(
            "pages/arch.md".to_owned(),
            "alias:: mvp, arch-v1\n- Core architecture\n".to_owned(),
        );
        vault.insert(
            "pages/spec.org".to_owned(),
            "#+ALIAS: org-alias\n* Org Spec\n".to_owned(),
        );
        vault.insert(
            "pages/notes.md".to_owned(),
            "- Plain mvp mention here\n- Skip `mvp` and [[mvp]]\n".to_owned(),
        );
        vault.insert(
            "pages/secret.md".to_owned(),
            "- mvp ghp_123456789012345678901234567890123456\n".to_owned(),
        );
        assert_eq!(
            resolve_page_or_alias("arch", &vault),
            Some(("pages/arch.md".to_owned(), false))
        );
        assert_eq!(
            resolve_page_or_alias("MVP", &vault),
            Some(("pages/arch.md".to_owned(), true))
        );
        assert_eq!(
            resolve_page_or_alias("org-alias", &vault),
            Some(("pages/spec.org".to_owned(), true))
        );
        let hits = find_unlinked_alias_mentions(
            &vault,
            "pages/arch.md",
            &["mvp".to_owned(), "arch-v1".to_owned()],
            |s| s.contains("ghp_"),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].src_rel_path, "pages/notes.md");
        assert_eq!(hits[0].block_idx, 0);
        assert_eq!(hits[0].alias, "mvp");
    }

    #[test]
    fn namespace_breadcrumbs_parent_and_hierarchy_handle_triple_underscore_nested_and_journals() {
        assert_eq!(
            namespace_slug_from_rel_path("pages/arch___net___tls.md").as_deref(),
            Some("arch/net/tls")
        );
        assert_eq!(
            namespace_slug_from_rel_path("pages/arch/net/quic.org").as_deref(),
            Some("arch/net/quic")
        );
        assert_eq!(namespace_slug_from_rel_path("journals/2027_01_01.md"), None);
        assert_eq!(namespace_slug_from_rel_path("pages/../secret.md"), None);
        assert_eq!(namespace_slug_from_rel_path("pages/.hidden.md"), None);
        assert_eq!(
            parent_namespace_slug("arch/net/tls").as_deref(),
            Some("arch/net")
        );
        assert_eq!(parent_namespace_slug("arch"), None);

        let crumbs = namespace_breadcrumbs("arch/net/tls");
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[0].label, "arch");
        assert_eq!(crumbs[0].full_slug, "arch");
        assert_eq!(crumbs[1].full_slug, "arch/net");
        assert_eq!(crumbs[2].full_slug, "arch/net/tls");

        let paths = [
            "pages/arch.md",
            "pages/arch___net.md",
            "pages/arch___net___tls.md",
            "pages/arch/net/quic.org",
            "pages/other.md",
            "journals/2027_01_01.md",
        ];
        let h = collect_namespace_hierarchy("arch", paths);
        assert_eq!(h.prefix, "arch");
        assert_eq!(h.children.len(), 3);
        assert_eq!(h.children[0].slug, "arch/net");
        assert!(h.children[0].direct_child);
        assert_eq!(h.children[0].depth, 0);
        assert_eq!(h.children[1].slug, "arch/net/quic");
        assert!(!h.children[1].direct_child);
        assert_eq!(h.children[1].depth, 1);
        assert_eq!(h.children[2].slug, "arch/net/tls");
        let tree = format_namespace_tree(&h);
        assert!(tree.contains("- arch/net (pages/arch___net.md)"));
        assert!(tree.contains("  - arch/net/quic (pages/arch/net/quic.org)"));
        assert!(tree.contains("  - arch/net/tls (pages/arch___net___tls.md)"));
    }
}
