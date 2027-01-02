//! Additive editor frame DTOs carried over the frozen 8-symbol C-ABI (`FF-186`).

use crate::MobileError;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher, is_sensitive_search_path};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use zeroize::Zeroize;

/// Maximum byte length accepted for an editor frame path.
pub const MAX_EDITOR_FRAME_PATH_BYTES: usize = 4_096;
/// Maximum byte length accepted for an editor frame operation payload (`64 KiB`).
pub const MAX_EDITOR_FRAME_OP_BYTES: usize = 65_536;
/// Maximum byte length accepted for a Goto query frame.
pub const MAX_EDITOR_FRAME_QUERY_BYTES: usize = 512;
/// Maximum byte length accepted for a macro playback name.
pub const MAX_EDITOR_FRAME_MACRO_NAME_BYTES: usize = 128;
/// Maximum byte length accepted for a document identifier.
pub const MAX_EDITOR_FRAME_DOC_ID_BYTES: usize = 128;
/// Maximum lines returned in one [`EditorViewportDiff`].
pub const MAX_EDITOR_VIEWPORT_LINES: usize = 256;
/// Maximum concurrent open documents tracked by [`MobileEditorFrameState`].
pub const MAX_EDITOR_OPEN_DOCS: usize = 64;
/// Maximum find hits returned per [`EditorFrameResponse::FindResult`].
pub const MAX_EDITOR_FIND_HITS: usize = 256;

/// Error code for malformed or disallowed editor frame arguments.
pub const EDITOR_ERR_INVALID_ARG: u32 = 1;
/// Error code for secret-bearing editor frame payloads.
pub const EDITOR_ERR_SECRET_BLOCKED: u32 = 2;
/// Error code for requests that target an unknown document identifier.
pub const EDITOR_ERR_UNKNOWN_DOC: u32 = 3;
/// Error code for optimistic revision mismatches in `ApplyOp`.
pub const EDITOR_ERR_REV_MISMATCH: u32 = 4;
/// Error code when the open-document table reaches [`MAX_EDITOR_OPEN_DOCS`].
pub const EDITOR_ERR_CAPACITY: u32 = 5;

/// Single UTF-8 find hit returned inside [`EditorFrameResponse::FindResult`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorFindHit {
    pub line: u32,
    pub start_col: u32,
    pub end_col: u32,
    pub preview: String,
}

/// Live Sublime-style status snapshot for an open mobile document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorDocStatus {
    pub doc_id: String,
    pub path: String,
    pub rev: u64,
    pub line: u32,
    pub col: u32,
    pub line_count: u32,
    pub bookmarks: Vec<u32>,
    pub find_query: String,
    pub find_matches: u32,
    pub find_active_index: u32,
}

/// Additive editor request frame carried inside `MobileRequest::EditorFrame`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EditorFrameRequest {
    Open {
        path: String,
    },
    ApplyOp {
        doc_id: String,
        base_rev: u64,
        op_bytes: Vec<u8>,
    },
    Save {
        doc_id: String,
        expected_blake3: [u8; 32],
    },
    GotoQuery {
        query: String,
    },
    PlayMacro {
        macro_name: String,
    },
    Find {
        doc_id: String,
        query: String,
        case_sensitive: bool,
        whole_word: bool,
    },
    FindStep {
        doc_id: String,
        forward: bool,
    },
    GotoLine {
        doc_id: String,
        line: u32,
        col: u32,
    },
    ToggleBookmark {
        doc_id: String,
        line: u32,
    },
    JumpBookmark {
        doc_id: String,
        forward: bool,
    },
    GetStatus {
        doc_id: String,
    },
    Close {
        doc_id: String,
    },
}

/// Additive editor response frame carried inside `MobileResponse::EditorFrameReply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EditorFrameResponse {
    Ack {
        doc_id: String,
        rev: u64,
    },
    Error {
        code: u32,
        message: String,
    },
    FindResult {
        doc_id: String,
        rev: u64,
        total_matches: u32,
        active_index: u32,
        hits: Vec<EditorFindHit>,
    },
    Status(EditorDocStatus),
}

/// Bounded viewport diff emitted to mobile hosts over `MobileEvent::EditorViewportUpdated`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorViewportDiff {
    pub doc_id: String,
    pub rev: u64,
    pub first_line: u32,
    pub lines: Vec<String>,
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
}

fn is_windows_reserved_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    matches!(
        stem.to_ascii_uppercase().as_str(),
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
    )
}

fn strip_invisible_and_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || nc == '\u{009C}' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if crate::security::is_bidi_or_invisible_control(c) || c.is_control() {
            continue;
        }
        out.push(c);
    }
    out
}

fn is_valid_editor_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_EDITOR_FRAME_PATH_BYTES
        || raw.trim() != raw
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains("//")
        || has_control_or_bidi(raw)
    {
        return false;
    }
    let path = Path::new(raw);
    if path.components().any(|comp| {
        matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return false;
    }
    for seg in raw.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_segment(seg)
        {
            return false;
        }
    }
    !is_sensitive_search_path(raw)
}

fn is_valid_doc_id(doc_id: &str) -> bool {
    !doc_id.is_empty()
        && doc_id.len() <= MAX_EDITOR_FRAME_DOC_ID_BYTES
        && doc_id.trim() == doc_id
        && !doc_id.chars().any(char::is_whitespace)
        && !has_control_or_bidi(doc_id)
}

fn err_response(code: u32, message: impl Into<String>) -> EditorFrameResponse {
    EditorFrameResponse::Error {
        code,
        message: message.into(),
    }
}

#[derive(Debug, Clone)]
struct MobileDocRecord {
    path: String,
    rev: u64,
    lines: Vec<String>,
    cursor_line: u32,
    cursor_col: u32,
    bookmarks: BTreeSet<u32>,
    find_query: String,
    find_case_sensitive: bool,
    find_whole_word: bool,
    find_active_index: usize,
}

impl MobileDocRecord {
    fn new(path: String) -> Self {
        Self {
            path,
            rev: 0,
            lines: Vec::new(),
            cursor_line: 1,
            cursor_col: 1,
            bookmarks: BTreeSet::new(),
            find_query: String::new(),
            find_case_sensitive: false,
            find_whole_word: false,
            find_active_index: 0,
        }
    }

    fn zeroize_content(&mut self) {
        for line in &mut self.lines {
            line.zeroize();
        }
        self.lines.clear();
        self.find_query.zeroize();
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn find_hits_in_line(
    line_num: u32,
    line: &str,
    query: &str,
    case_sensitive: bool,
    whole_word: bool,
    remaining: usize,
) -> Vec<EditorFindHit> {
    if query.is_empty() || remaining == 0 {
        return Vec::new();
    }
    let hay_chars: Vec<char> = if case_sensitive {
        line.chars().collect()
    } else {
        line.to_lowercase().chars().collect()
    };
    let needle_chars: Vec<char> = if case_sensitive {
        query.chars().collect()
    } else {
        query.to_lowercase().chars().collect()
    };
    if needle_chars.is_empty() || hay_chars.len() < needle_chars.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let preview = truncate_chars(line, 160);
    let mut i = 0usize;
    let n = needle_chars.len();
    while i + n <= hay_chars.len() && hits.len() < remaining {
        if hay_chars[i..i + n] == needle_chars[..] {
            let boundary_ok = if whole_word {
                let left_ok = i == 0 || !is_word_char(hay_chars[i - 1]);
                let right_ok = i + n == hay_chars.len() || !is_word_char(hay_chars[i + n]);
                left_ok && right_ok
            } else {
                true
            };
            if boundary_ok {
                let start_col = u32::try_from(i + 1).unwrap_or(u32::MAX);
                let end_col = u32::try_from(i + n + 1).unwrap_or(u32::MAX);
                hits.push(EditorFindHit {
                    line: line_num,
                    start_col,
                    end_col,
                    preview: preview.clone(),
                });
                i += n;
                continue;
            }
        }
        i += 1;
    }
    hits
}

fn compute_find_hits(
    lines: &[String],
    query: &str,
    case_sensitive: bool,
    whole_word: bool,
) -> Vec<EditorFindHit> {
    if query.is_empty() {
        return Vec::new();
    }
    let mut all = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let remaining = MAX_EDITOR_FIND_HITS.saturating_sub(all.len());
        if remaining == 0 {
            break;
        }
        let line_num = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        all.extend(find_hits_in_line(
            line_num,
            line,
            query,
            case_sensitive,
            whole_word,
            remaining,
        ));
    }
    all
}

fn build_viewport_around(
    doc_id: &str,
    doc: &MobileDocRecord,
    center_line_1: u32,
) -> EditorViewportDiff {
    let total = doc.lines.len();
    if total == 0 {
        return EditorViewportDiff {
            doc_id: doc_id.to_owned(),
            rev: doc.rev,
            first_line: 0,
            lines: Vec::new(),
        };
    }
    let half = MAX_EDITOR_VIEWPORT_LINES / 2;
    let center_0 = usize::try_from(center_line_1.saturating_sub(1))
        .unwrap_or(0)
        .min(total - 1);
    let max_start = total.saturating_sub(MAX_EDITOR_VIEWPORT_LINES);
    let start_0 = center_0.saturating_sub(half).min(max_start);
    let end_0 = start_0.saturating_add(MAX_EDITOR_VIEWPORT_LINES).min(total);
    EditorViewportDiff {
        doc_id: doc_id.to_owned(),
        rev: doc.rev,
        first_line: u32::try_from(start_0).unwrap_or(0),
        lines: doc.lines[start_0..end_0].to_vec(),
    }
}

fn parse_goto_location(raw: &str) -> Option<(Option<&str>, u32, u32)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(':') {
        let mut parts = rest.split(':');
        let line = parts.next()?.parse::<u32>().ok()?.max(1);
        let col = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .map_or(1, |c| c.max(1));
        return Some((None, line, col));
    }
    let mut parts = trimmed.rsplitn(3, ':');
    let last = parts.next()?;
    let mid = parts.next()?;
    if let Some(path_part) = parts.next() {
        let line = mid.parse::<u32>().ok()?.max(1);
        let col = last.parse::<u32>().ok()?.max(1);
        return Some((Some(path_part), line, col));
    }
    let line = last.parse::<u32>().ok()?.max(1);
    Some((Some(mid), line, 1))
}

fn status_from_doc(doc_id: &str, doc: &MobileDocRecord) -> EditorDocStatus {
    let hits = compute_find_hits(
        &doc.lines,
        &doc.find_query,
        doc.find_case_sensitive,
        doc.find_whole_word,
    );
    let total = hits.len();
    let active_index = if total == 0 {
        0
    } else {
        u32::try_from(doc.find_active_index.min(total - 1) + 1).unwrap_or(u32::MAX)
    };
    EditorDocStatus {
        doc_id: doc_id.to_owned(),
        path: doc.path.clone(),
        rev: doc.rev,
        line: doc.cursor_line,
        col: doc.cursor_col,
        line_count: u32::try_from(doc.lines.len().max(1)).unwrap_or(u32::MAX),
        bookmarks: doc.bookmarks.iter().copied().collect(),
        find_query: doc.find_query.clone(),
        find_matches: u32::try_from(total).unwrap_or(u32::MAX),
        find_active_index: active_index,
    }
}

/// Lightweight per-session tracker for thin mobile editor frames (zero `srx-editor` linkage).
#[derive(Debug, Default)]
pub struct MobileEditorFrameState {
    docs: BTreeMap<String, MobileDocRecord>,
    active_doc_id: Option<String>,
    next_doc_seq: u64,
}

impl MobileEditorFrameState {
    /// Creates an empty mobile editor frame state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of tracked open documents.
    pub fn open_doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Validates and handles one [`EditorFrameRequest`] fail-closed.
    pub fn handle_request(
        &mut self,
        req: EditorFrameRequest,
    ) -> Result<(EditorFrameResponse, Option<EditorViewportDiff>), MobileError> {
        match req {
            EditorFrameRequest::Open { path } => {
                if !is_valid_editor_path(&path) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "editor path rejected"),
                        None,
                    ));
                }
                if self.docs.len() >= MAX_EDITOR_OPEN_DOCS {
                    return Ok((
                        err_response(EDITOR_ERR_CAPACITY, "open document limit reached"),
                        None,
                    ));
                }
                self.next_doc_seq = self.next_doc_seq.saturating_add(1);
                let doc_id = format!("doc-{}", self.next_doc_seq);
                self.docs.insert(doc_id.clone(), MobileDocRecord::new(path));
                self.active_doc_id = Some(doc_id.clone());
                let viewport = EditorViewportDiff {
                    doc_id: doc_id.clone(),
                    rev: 0,
                    first_line: 0,
                    lines: Vec::new(),
                };
                Ok((EditorFrameResponse::Ack { doc_id, rev: 0 }, Some(viewport)))
            }
            EditorFrameRequest::ApplyOp {
                doc_id,
                base_rev,
                mut op_bytes,
            } => {
                if op_bytes.len() > MAX_EDITOR_FRAME_OP_BYTES {
                    let bytes = op_bytes.len();
                    op_bytes.zeroize();
                    return Err(MobileError::DraftTooLarge {
                        bytes,
                        max_bytes: MAX_EDITOR_FRAME_OP_BYTES,
                    });
                }
                let matcher = LinearSecretMatcher::new();
                let mut raw_text = String::from_utf8_lossy(&op_bytes).into_owned();
                let mut stripped = strip_invisible_and_controls(&raw_text);
                let secret_found =
                    matches!(matcher.scan(&op_bytes), ScrubStatus::SecretFound { .. })
                        || matches!(
                            matcher.scan(stripped.as_bytes()),
                            ScrubStatus::SecretFound { .. }
                        );
                if secret_found {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Err(MobileError::SecretBlocked);
                }
                if !is_valid_doc_id(&doc_id) {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get_mut(&doc_id) else {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                if doc.rev != base_rev {
                    op_bytes.zeroize();
                    raw_text.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_REV_MISMATCH, "document revision mismatch"),
                        None,
                    ));
                }
                doc.rev = doc.rev.saturating_add(1);
                let next_rev = doc.rev;
                let scrubbed_lines: Vec<String> =
                    raw_text.lines().map(strip_invisible_and_controls).collect();
                for old in &mut doc.lines {
                    old.zeroize();
                }
                doc.lines = scrubbed_lines;
                let max_line = u32::try_from(doc.lines.len().max(1)).unwrap_or(u32::MAX);
                doc.cursor_line = doc.cursor_line.clamp(1, max_line);
                doc.bookmarks.retain(|&ln| ln >= 1 && ln <= max_line);
                self.active_doc_id = Some(doc_id.clone());
                let lines: Vec<String> = doc
                    .lines
                    .iter()
                    .take(MAX_EDITOR_VIEWPORT_LINES)
                    .cloned()
                    .collect();
                op_bytes.zeroize();
                raw_text.zeroize();
                stripped.zeroize();
                let viewport = EditorViewportDiff {
                    doc_id: doc_id.clone(),
                    rev: next_rev,
                    first_line: 0,
                    lines,
                };
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id,
                        rev: next_rev,
                    },
                    Some(viewport),
                ))
            }
            EditorFrameRequest::Save {
                doc_id,
                expected_blake3,
            } => {
                if expected_blake3 == [0u8; 32] {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "save requires non-zero digest"),
                        None,
                    ));
                }
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id,
                        rev: doc.rev,
                    },
                    None,
                ))
            }
            EditorFrameRequest::GotoQuery { mut query } => {
                if query.trim().is_empty()
                    || query.len() > MAX_EDITOR_FRAME_QUERY_BYTES
                    || has_control_or_bidi(&query)
                {
                    query.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid goto query"),
                        None,
                    ));
                }
                let matcher = LinearSecretMatcher::new();
                let mut stripped = strip_invisible_and_controls(&query);
                let has_secret = matches!(
                    matcher.scan(query.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) || matches!(
                    matcher.scan(stripped.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                );
                if has_secret {
                    query.zeroize();
                    stripped.zeroize();
                    return Err(MobileError::SecretBlocked);
                }
                if let Some((path_opt, line, col)) = parse_goto_location(&stripped) {
                    let matched_id = match path_opt {
                        Some(p) => self
                            .docs
                            .iter()
                            .find(|(_, d)| d.path == p || d.path.ends_with(p))
                            .map(|(id, _)| id.clone()),
                        None => self.active_doc_id.clone(),
                    };
                    if let Some(id) = matched_id
                        && let Some(doc) = self.docs.get_mut(&id)
                    {
                        let max_line = u32::try_from(doc.lines.len().max(1)).unwrap_or(u32::MAX);
                        doc.cursor_line = line.clamp(1, max_line);
                        doc.cursor_col = col.max(1);
                        self.active_doc_id = Some(id.clone());
                        let vp = build_viewport_around(&id, doc, doc.cursor_line);
                        let rev = doc.rev;
                        query.zeroize();
                        stripped.zeroize();
                        return Ok((EditorFrameResponse::Ack { doc_id: id, rev }, Some(vp)));
                    }
                }
                query.zeroize();
                stripped.zeroize();
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id: String::new(),
                        rev: 0,
                    },
                    None,
                ))
            }
            EditorFrameRequest::PlayMacro { macro_name } => {
                if macro_name.is_empty()
                    || macro_name.trim() != macro_name
                    || macro_name.len() > MAX_EDITOR_FRAME_MACRO_NAME_BYTES
                    || macro_name.contains('/')
                    || macro_name.contains('\\')
                    || macro_name.contains("..")
                    || macro_name.chars().any(char::is_whitespace)
                    || has_control_or_bidi(&macro_name)
                {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid macro name"),
                        None,
                    ));
                }
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id: String::new(),
                        rev: 0,
                    },
                    None,
                ))
            }
            EditorFrameRequest::Find {
                doc_id,
                mut query,
                case_sensitive,
                whole_word,
            } => {
                if query.is_empty()
                    || query.len() > MAX_EDITOR_FRAME_QUERY_BYTES
                    || has_control_or_bidi(&query)
                {
                    query.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid find query"),
                        None,
                    ));
                }
                let matcher = LinearSecretMatcher::new();
                let mut stripped = strip_invisible_and_controls(&query);
                let has_secret = matches!(
                    matcher.scan(query.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) || matches!(
                    matcher.scan(stripped.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                );
                if has_secret {
                    query.zeroize();
                    stripped.zeroize();
                    return Err(MobileError::SecretBlocked);
                }
                if !is_valid_doc_id(&doc_id) {
                    query.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get_mut(&doc_id) else {
                    query.zeroize();
                    stripped.zeroize();
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                doc.find_query.zeroize();
                doc.find_query = stripped;
                doc.find_case_sensitive = case_sensitive;
                doc.find_whole_word = whole_word;
                doc.find_active_index = 0;
                query.zeroize();
                let hits = compute_find_hits(
                    &doc.lines,
                    &doc.find_query,
                    doc.find_case_sensitive,
                    doc.find_whole_word,
                );
                let total = hits.len();
                let (active_index, vp) = if let Some(first) = hits.first() {
                    doc.cursor_line = first.line;
                    doc.cursor_col = first.start_col;
                    (1u32, Some(build_viewport_around(&doc_id, doc, first.line)))
                } else {
                    (0u32, None)
                };
                self.active_doc_id = Some(doc_id.clone());
                Ok((
                    EditorFrameResponse::FindResult {
                        doc_id,
                        rev: doc.rev,
                        total_matches: u32::try_from(total).unwrap_or(u32::MAX),
                        active_index,
                        hits,
                    },
                    vp,
                ))
            }
            EditorFrameRequest::FindStep { doc_id, forward } => {
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get_mut(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                let hits = compute_find_hits(
                    &doc.lines,
                    &doc.find_query,
                    doc.find_case_sensitive,
                    doc.find_whole_word,
                );
                let total = hits.len();
                if total == 0 {
                    doc.find_active_index = 0;
                    return Ok((
                        EditorFrameResponse::FindResult {
                            doc_id,
                            rev: doc.rev,
                            total_matches: 0,
                            active_index: 0,
                            hits,
                        },
                        None,
                    ));
                }
                // An edit can shrink the match list after the last step. Clamp first, so the
                // step and `active_index` stay inside `1..=total`, as `GetStatus` reports.
                doc.find_active_index = doc.find_active_index.min(total - 1);
                doc.find_active_index = if forward {
                    (doc.find_active_index + 1) % total
                } else if doc.find_active_index == 0 {
                    total - 1
                } else {
                    doc.find_active_index - 1
                };
                let active_index = u32::try_from(doc.find_active_index + 1).unwrap_or(u32::MAX);
                let vp = if let Some(hit) = hits.get(doc.find_active_index) {
                    doc.cursor_line = hit.line;
                    doc.cursor_col = hit.start_col;
                    Some(build_viewport_around(&doc_id, doc, hit.line))
                } else {
                    None
                };
                self.active_doc_id = Some(doc_id.clone());
                Ok((
                    EditorFrameResponse::FindResult {
                        doc_id,
                        rev: doc.rev,
                        total_matches: u32::try_from(total).unwrap_or(u32::MAX),
                        active_index,
                        hits,
                    },
                    vp,
                ))
            }
            EditorFrameRequest::GotoLine { doc_id, line, col } => {
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get_mut(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                let max_line = u32::try_from(doc.lines.len().max(1)).unwrap_or(u32::MAX);
                doc.cursor_line = line.clamp(1, max_line);
                doc.cursor_col = col.max(1);
                self.active_doc_id = Some(doc_id.clone());
                let vp = build_viewport_around(&doc_id, doc, doc.cursor_line);
                Ok((
                    EditorFrameResponse::Ack {
                        doc_id,
                        rev: doc.rev,
                    },
                    Some(vp),
                ))
            }
            EditorFrameRequest::ToggleBookmark { doc_id, line } => {
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get_mut(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                let max_line = u32::try_from(doc.lines.len().max(1)).unwrap_or(u32::MAX);
                let target = line.clamp(1, max_line);
                if !doc.bookmarks.remove(&target) {
                    doc.bookmarks.insert(target);
                }
                Ok((
                    EditorFrameResponse::Status(status_from_doc(&doc_id, doc)),
                    None,
                ))
            }
            EditorFrameRequest::JumpBookmark { doc_id, forward } => {
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get_mut(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                if doc.bookmarks.is_empty() {
                    return Ok((
                        EditorFrameResponse::Status(status_from_doc(&doc_id, doc)),
                        None,
                    ));
                }
                let target = if forward {
                    doc.bookmarks
                        .range((doc.cursor_line.saturating_add(1))..)
                        .next()
                        .or_else(|| doc.bookmarks.iter().next())
                        .copied()
                } else {
                    doc.bookmarks
                        .range(..doc.cursor_line)
                        .next_back()
                        .or_else(|| doc.bookmarks.iter().next_back())
                        .copied()
                };
                let vp = if let Some(ln) = target {
                    doc.cursor_line = ln;
                    doc.cursor_col = 1;
                    Some(build_viewport_around(&doc_id, doc, ln))
                } else {
                    None
                };
                Ok((
                    EditorFrameResponse::Status(status_from_doc(&doc_id, doc)),
                    vp,
                ))
            }
            EditorFrameRequest::GetStatus { doc_id } => {
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(doc) = self.docs.get(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                Ok((
                    EditorFrameResponse::Status(status_from_doc(&doc_id, doc)),
                    None,
                ))
            }
            EditorFrameRequest::Close { doc_id } => {
                if !is_valid_doc_id(&doc_id) {
                    return Ok((
                        err_response(EDITOR_ERR_INVALID_ARG, "invalid document id"),
                        None,
                    ));
                }
                let Some(mut doc) = self.docs.remove(&doc_id) else {
                    return Ok((
                        err_response(EDITOR_ERR_UNKNOWN_DOC, "unknown document id"),
                        None,
                    ));
                };
                let rev = doc.rev;
                doc.zeroize_content();
                if self.active_doc_id.as_deref() == Some(doc_id.as_str()) {
                    self.active_doc_id = self.docs.keys().next().cloned();
                }
                Ok((EditorFrameResponse::Ack { doc_id, rev }, None))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_roundtrip_and_deny_unknown_fields() -> Result<(), Box<dyn std::error::Error>> {
        let req = EditorFrameRequest::ApplyOp {
            doc_id: "doc-1".to_owned(),
            base_rev: 2,
            op_bytes: b"hello".to_vec(),
        };
        let encoded = postcard::to_allocvec(&req)?;
        let decoded: EditorFrameRequest = postcard::from_bytes(&encoded)?;
        assert_eq!(decoded, req);

        let resp = EditorFrameResponse::Ack {
            doc_id: "doc-1".to_owned(),
            rev: 3,
        };
        let encoded_resp = postcard::to_allocvec(&resp)?;
        let decoded_resp: EditorFrameResponse = postcard::from_bytes(&encoded_resp)?;
        assert_eq!(decoded_resp, resp);

        let diff = EditorViewportDiff {
            doc_id: "doc-1".to_owned(),
            rev: 3,
            first_line: 0,
            lines: vec!["hello".to_owned()],
        };
        let encoded_diff = postcard::to_allocvec(&diff)?;
        let decoded_diff: EditorViewportDiff = postcard::from_bytes(&encoded_diff)?;
        assert_eq!(decoded_diff, diff);

        let bad_json = r#"{"Open":{"path":"src/lib.rs","extra":true}}"#;
        assert!(serde_json::from_str::<EditorFrameRequest>(bad_json).is_err());
        let bad_resp = r#"{"Ack":{"doc_id":"doc-1","rev":0,"extra":1}}"#;
        assert!(serde_json::from_str::<EditorFrameResponse>(bad_resp).is_err());
        let bad_diff = r#"{"doc_id":"doc-1","rev":0,"first_line":0,"lines":[],"extra":1}"#;
        assert!(serde_json::from_str::<EditorViewportDiff>(bad_diff).is_err());
        Ok(())
    }

    #[test]
    fn open_rejects_traversal_and_sensitive_paths() -> Result<(), MobileError> {
        let mut state = MobileEditorFrameState::new();
        for bad in [
            "",
            "../etc/passwd",
            "src/../../x",
            ".env",
            "a\\b.rs",
            "a\0b",
        ] {
            let (resp, vp) = state.handle_request(EditorFrameRequest::Open {
                path: bad.to_owned(),
            })?;
            assert!(
                matches!(
                    resp,
                    EditorFrameResponse::Error {
                        code: EDITOR_ERR_INVALID_ARG,
                        ..
                    }
                ),
                "expected rejection for path {bad:?}, got {resp:?}"
            );
            assert!(vp.is_none());
        }
        assert_eq!(state.open_doc_count(), 0);
        Ok(())
    }

    #[test]
    fn apply_op_save_goto_and_macro_enforce_bounds_rev_and_secrets() -> Result<(), MobileError> {
        let mut state = MobileEditorFrameState::new();
        let (open_resp, open_vp) = state.handle_request(EditorFrameRequest::Open {
            path: "src/main.rs".to_owned(),
        })?;
        let doc_id = match open_resp {
            EditorFrameResponse::Ack { doc_id, rev: 0 } => doc_id,
            other => panic!("unexpected open response: {other:?}"),
        };
        assert!(open_vp.is_some());

        let (bad_rev, _) = state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 5,
            op_bytes: b"fn main() {}\n".to_vec(),
        })?;
        assert!(matches!(
            bad_rev,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_REV_MISMATCH,
                ..
            }
        ));

        let too_big = vec![b'a'; MAX_EDITOR_FRAME_OP_BYTES + 1];
        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id: doc_id.clone(),
                base_rev: 0,
                op_bytes: too_big,
            }),
            Err(MobileError::DraftTooLarge {
                bytes: MAX_EDITOR_FRAME_OP_BYTES + 1,
                max_bytes: MAX_EDITOR_FRAME_OP_BYTES,
            })
        );

        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id: doc_id.clone(),
                base_rev: 0,
                op_bytes: b"ghp_1234567890abcdefghijklmnop".to_vec(),
            }),
            Err(MobileError::SecretBlocked)
        );

        let obf = "ghp_\u{200B}1234567890abcdefghijklmnop".as_bytes().to_vec();
        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id: doc_id.clone(),
                base_rev: 0,
                op_bytes: obf,
            }),
            Err(MobileError::SecretBlocked)
        );

        let (ok_resp, ok_vp) = state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 0,
            op_bytes: b"fn main() {}\nlet x = 1;\n".to_vec(),
        })?;
        assert_eq!(
            ok_resp,
            EditorFrameResponse::Ack {
                doc_id: doc_id.clone(),
                rev: 1,
            }
        );
        assert_eq!(
            ok_vp.as_ref().map(|v| v.lines.len()),
            Some(2),
            "expected two viewport lines"
        );

        let (zero_save, _) = state.handle_request(EditorFrameRequest::Save {
            doc_id: doc_id.clone(),
            expected_blake3: [0u8; 32],
        })?;
        assert!(matches!(
            zero_save,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));

        let (ok_save, _) = state.handle_request(EditorFrameRequest::Save {
            doc_id: doc_id.clone(),
            expected_blake3: [0xAB; 32],
        })?;
        assert_eq!(ok_save, EditorFrameResponse::Ack { doc_id, rev: 1 });

        let (bad_goto, _) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: String::new(),
        })?;
        assert!(matches!(
            bad_goto,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        let (ok_goto, _) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: "main.rs:1".to_owned(),
        })?;
        assert!(matches!(ok_goto, EditorFrameResponse::Ack { .. }));

        let (bad_macro, _) = state.handle_request(EditorFrameRequest::PlayMacro {
            macro_name: "bad\u{202E}name".to_owned(),
        })?;
        assert!(matches!(
            bad_macro,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        let (ok_macro, _) = state.handle_request(EditorFrameRequest::PlayMacro {
            macro_name: "trim_eol".to_owned(),
        })?;
        assert!(matches!(ok_macro, EditorFrameResponse::Ack { .. }));
        Ok(())
    }

    #[test]
    fn rejects_abs_and_drive_paths_ansi_split_secrets_and_blank_queries_or_macros()
    -> Result<(), MobileError> {
        let mut state = MobileEditorFrameState::new();
        for bad in [
            "/etc/passwd",
            "C:/Windows/win.ini",
            "src/CON.rs",
            "src/a.rs.",
            " src/a.rs ",
        ] {
            let (resp, vp) = state.handle_request(EditorFrameRequest::Open {
                path: bad.to_owned(),
            })?;
            assert!(
                matches!(
                    resp,
                    EditorFrameResponse::Error {
                        code: EDITOR_ERR_INVALID_ARG,
                        ..
                    }
                ),
                "expected reject for {bad:?}"
            );
            assert!(vp.is_none());
        }

        let (open_resp, _) = state.handle_request(EditorFrameRequest::Open {
            path: "src/lib.rs".to_owned(),
        })?;
        let doc_id = match open_resp {
            EditorFrameResponse::Ack { doc_id, .. } => doc_id,
            other => panic!("unexpected open: {other:?}"),
        };
        assert_eq!(
            state.handle_request(EditorFrameRequest::ApplyOp {
                doc_id,
                base_rev: 0,
                op_bytes: b"ghp_\x1b[31m1234567890abcdefghijklmnop".to_vec(),
            }),
            Err(MobileError::SecretBlocked)
        );
        assert_eq!(
            state.handle_request(EditorFrameRequest::GotoQuery {
                query: "ghp_1234567890abcdefghijklmnop".to_owned(),
            }),
            Err(MobileError::SecretBlocked)
        );
        let (blank_q, _) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: "   ".to_owned(),
        })?;
        assert!(matches!(
            blank_q,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        let (trav_macro, _) = state.handle_request(EditorFrameRequest::PlayMacro {
            macro_name: "../evil".to_owned(),
        })?;
        assert!(matches!(
            trav_macro,
            EditorFrameResponse::Error {
                code: EDITOR_ERR_INVALID_ARG,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn mobile_sublime_wave7d_find_step_goto_bookmarks_status_and_close()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = MobileEditorFrameState::new();
        let (open_resp, _) = state.handle_request(EditorFrameRequest::Open {
            path: "src/main.rs".to_owned(),
        })?;
        let doc_id = match open_resp {
            EditorFrameResponse::Ack { doc_id, rev: 0 } => doc_id,
            other => return Err(format!("unexpected open resp: {other:?}").into()),
        };

        let sample = b"fn alpha() {}\nlet alphabet = alpha;\n// Alpha end\n".to_vec();
        let (apply_resp, _) = state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 0,
            op_bytes: sample,
        })?;
        assert!(matches!(
            apply_resp,
            EditorFrameResponse::Ack { rev: 1, .. }
        ));

        // Secret find query is blocked fail-closed.
        let synthetic_tok = format!("{}{}", "ghp_", "1234567890abcdefghijklmnop");
        assert_eq!(
            state.handle_request(EditorFrameRequest::Find {
                doc_id: doc_id.clone(),
                query: synthetic_tok,
                case_sensitive: false,
                whole_word: false,
            }),
            Err(MobileError::SecretBlocked)
        );

        // Case-insensitive substring finds 4 occurrences across 3 lines.
        let (find_resp, vp) = state.handle_request(EditorFrameRequest::Find {
            doc_id: doc_id.clone(),
            query: "alpha".to_owned(),
            case_sensitive: false,
            whole_word: false,
        })?;
        assert!(vp.is_some());
        match find_resp {
            EditorFrameResponse::FindResult {
                total_matches,
                active_index,
                hits,
                ..
            } => {
                assert_eq!(total_matches, 4);
                assert_eq!(active_index, 1);
                assert_eq!(hits[0].line, 1);
            }
            other => return Err(format!("unexpected find resp: {other:?}").into()),
        }

        // Whole-word case-sensitive finds exactly 2 occurrences ("alpha").
        let (ww_resp, _) = state.handle_request(EditorFrameRequest::Find {
            doc_id: doc_id.clone(),
            query: "alpha".to_owned(),
            case_sensitive: true,
            whole_word: true,
        })?;
        match ww_resp {
            EditorFrameResponse::FindResult {
                total_matches,
                active_index,
                ..
            } => {
                assert_eq!(total_matches, 2);
                assert_eq!(active_index, 1);
            }
            other => return Err(format!("unexpected ww resp: {other:?}").into()),
        }

        // FindStep forward -> 2/2, forward wrap -> 1/2, backward wrap -> 2/2.
        let (step1, _) = state.handle_request(EditorFrameRequest::FindStep {
            doc_id: doc_id.clone(),
            forward: true,
        })?;
        assert!(matches!(
            step1,
            EditorFrameResponse::FindResult {
                active_index: 2,
                total_matches: 2,
                ..
            }
        ));
        let (step2, _) = state.handle_request(EditorFrameRequest::FindStep {
            doc_id: doc_id.clone(),
            forward: true,
        })?;
        assert!(matches!(
            step2,
            EditorFrameResponse::FindResult {
                active_index: 1,
                total_matches: 2,
                ..
            }
        ));
        let (step_back, _) = state.handle_request(EditorFrameRequest::FindStep {
            doc_id: doc_id.clone(),
            forward: false,
        })?;
        assert!(matches!(
            step_back,
            EditorFrameResponse::FindResult {
                active_index: 2,
                total_matches: 2,
                ..
            }
        ));

        // GotoQuery compound path:line:col updates cursor and returns viewport.
        let (goto_resp, goto_vp) = state.handle_request(EditorFrameRequest::GotoQuery {
            query: "main.rs:2:5".to_owned(),
        })?;
        assert!(matches!(
            goto_resp,
            EditorFrameResponse::Ack { ref doc_id, rev: 1 } if !doc_id.is_empty()
        ));
        assert!(goto_vp.is_some());

        // Toggle & jump bookmarks.
        let _ = state.handle_request(EditorFrameRequest::ToggleBookmark {
            doc_id: doc_id.clone(),
            line: 1,
        })?;
        let _ = state.handle_request(EditorFrameRequest::ToggleBookmark {
            doc_id: doc_id.clone(),
            line: 3,
        })?;
        let (bm_resp, bm_vp) = state.handle_request(EditorFrameRequest::JumpBookmark {
            doc_id: doc_id.clone(),
            forward: true,
        })?;
        assert!(bm_vp.is_some());
        match bm_resp {
            EditorFrameResponse::Status(st) => {
                assert_eq!(st.line, 3);
                assert_eq!(st.bookmarks, vec![1, 3]);
            }
            other => return Err(format!("unexpected bm resp: {other:?}").into()),
        }

        // GotoLine clamps out-of-range lines safely.
        let _ = state.handle_request(EditorFrameRequest::GotoLine {
            doc_id: doc_id.clone(),
            line: 99,
            col: 4,
        })?;
        let (st_resp, _) = state.handle_request(EditorFrameRequest::GetStatus {
            doc_id: doc_id.clone(),
        })?;
        match st_resp {
            EditorFrameResponse::Status(st) => {
                assert_eq!(st.line, 3);
                assert_eq!(st.col, 4);
                assert_eq!(st.line_count, 3);
                assert_eq!(st.find_matches, 2);
            }
            other => return Err(format!("unexpected status resp: {other:?}").into()),
        }

        // Postcard roundtrip on new DTOs.
        let req = EditorFrameRequest::Find {
            doc_id: doc_id.clone(),
            query: "alpha".to_owned(),
            case_sensitive: true,
            whole_word: true,
        };
        let bytes = postcard::to_allocvec(&req)?;
        let decoded: EditorFrameRequest = postcard::from_bytes(&bytes)?;
        assert_eq!(decoded, req);

        // Close reclaims open document slot.
        let (close_resp, _) = state.handle_request(EditorFrameRequest::Close { doc_id })?;
        assert!(matches!(
            close_resp,
            EditorFrameResponse::Ack { rev: 1, .. }
        ));
        assert_eq!(state.open_doc_count(), 0);
        Ok(())
    }

    #[test]
    fn find_step_stays_in_range_after_an_edit_shrinks_the_matches()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = MobileEditorFrameState::new();
        let (open_resp, _) = state.handle_request(EditorFrameRequest::Open {
            path: "src/lib.rs".to_owned(),
        })?;
        let doc_id = match open_resp {
            EditorFrameResponse::Ack { doc_id, .. } => doc_id,
            other => return Err(format!("unexpected open resp: {other:?}").into()),
        };
        state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 0,
            op_bytes: b"x1\nx2\nx3\nx4\nx5\n".to_vec(),
        })?;
        let (find_resp, _) = state.handle_request(EditorFrameRequest::Find {
            doc_id: doc_id.clone(),
            query: "x".to_owned(),
            case_sensitive: true,
            whole_word: false,
        })?;
        assert!(matches!(
            find_resp,
            EditorFrameResponse::FindResult {
                total_matches: 5,
                ..
            }
        ));
        // Step to the last match (5 of 5).
        for _ in 0..4 {
            state.handle_request(EditorFrameRequest::FindStep {
                doc_id: doc_id.clone(),
                forward: true,
            })?;
        }
        // An edit leaves one match. The stored index still points at the fifth.
        state.handle_request(EditorFrameRequest::ApplyOp {
            doc_id: doc_id.clone(),
            base_rev: 1,
            op_bytes: b"x1\n".to_vec(),
        })?;
        for forward in [false, true] {
            let (step, vp) = state.handle_request(EditorFrameRequest::FindStep {
                doc_id: doc_id.clone(),
                forward,
            })?;
            match step {
                EditorFrameResponse::FindResult {
                    total_matches,
                    active_index,
                    ..
                } => {
                    assert_eq!((total_matches, active_index), (1, 1), "forward={forward}");
                }
                other => return Err(format!("unexpected step resp: {other:?}").into()),
            }
            assert!(
                vp.is_some(),
                "forward={forward}: the step must move the viewport"
            );
        }
        Ok(())
    }
}
