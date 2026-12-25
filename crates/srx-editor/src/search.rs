//! Provides a glob matcher, `.gitignore` rules, and a fuzzy scorer for `Goto Anything`.
//! Includes two-pass workspace search (`FF-043`, `wasm32`-clean, no `std::fs`).

use crate::buffer::{BufferError, TextBuffer};
use srx_proto::ByteOffset;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use thiserror::Error;

/// Maximum UTF-8 bytes to copy into each [`SearchMatch::preview`].
pub const MAX_SEARCH_PREVIEW_BYTES: usize = 256;

/// Prefix length in bytes that [`is_likely_binary`] checks.
pub const BINARY_SNIFF_BYTES: usize = 8_192;

/// Maximum `.gitignore` file size in bytes that [`GitIgnoreRules`] accepts.
pub const MAX_GITIGNORE_BYTES: usize = 256 * 1024;

/// Maximum rules to parse from one `.gitignore` file.
pub const MAX_GITIGNORE_RULES_PER_FILE: usize = 2_048;

/// Maximum active rules to store in one [`GitIgnoreRules`] set.
pub const MAX_GITIGNORE_TOTAL_RULES: usize = 8_192;

/// Maximum length in bytes of one glob pattern.
pub const MAX_GLOB_PATTERN_BYTES: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobTokenOwned {
    DoubleStarSlash { can_be_empty: bool },
    DoubleStar,
    Star,
    AnyNonSlash,
    Class { neg: bool, chars: Vec<u8> },
    Literal(u8),
}

/// Compiled glob matcher in pure Rust. Supports `*`, `?`, `**`, `[abc]`, and `!` negation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobPattern {
    raw: String,
    negated: bool,
    tokens: Vec<GlobTokenOwned>,
    has_slash: bool,
    oversized: bool,
}

impl GlobPattern {
    /// Compiles a glob expression once with normalized `/` separators.
    pub fn new(raw: &str) -> Self {
        let (negated, rest) = match raw.strip_prefix('!') {
            Some(stripped) => (true, stripped),
            None => (false, raw),
        };
        if rest.len() > MAX_GLOB_PATTERN_BYTES {
            return Self {
                raw: raw.to_owned(),
                negated,
                tokens: Vec::new(),
                has_slash: false,
                oversized: true,
            };
        }
        let normalized = normalize_slashes(rest);
        let has_slash = normalized.contains('/');
        let tokens = tokenize_glob(normalized.as_bytes());
        Self {
            raw: raw.to_owned(),
            negated,
            tokens,
            has_slash,
            oversized: false,
        }
    }

    /// Returns the raw pattern string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `true` when the raw pattern starts with `!`.
    pub fn is_negated(&self) -> bool {
        self.negated
    }

    /// Returns `true` when the positive pattern matches `path`.
    pub fn matches_raw(&self, path: &str) -> bool {
        if self.oversized {
            return false;
        }
        let normalized = normalize_slashes(path);
        glob_match_tokens(&self.tokens, normalized.as_bytes())
    }

    /// Returns `true` when `path` matches the glob rule (with leading `!` negation).
    pub fn matches(&self, path: &str) -> bool {
        let matched = self.matches_raw(path);
        if self.negated { !matched } else { matched }
    }
}

fn normalize_slashes(path: &str) -> String {
    if path.contains('\\') {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    }
}

fn tokenize_glob(pat: &[u8]) -> Vec<GlobTokenOwned> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < pat.len() {
        if i + 1 < pat.len() && pat[i] == b'*' && pat[i + 1] == b'*' {
            let preceded_by_boundary = i == 0 || pat[i - 1] == b'/';
            while i < pat.len() && pat[i] == b'*' {
                i += 1;
            }
            if i < pat.len() && pat[i] == b'/' {
                i += 1;
                tokens.push(GlobTokenOwned::DoubleStarSlash {
                    can_be_empty: preceded_by_boundary,
                });
            } else {
                tokens.push(GlobTokenOwned::DoubleStar);
            }
        } else if pat[i] == b'*' {
            i += 1;
            if !matches!(
                tokens.last(),
                Some(GlobTokenOwned::Star | GlobTokenOwned::DoubleStar)
            ) {
                tokens.push(GlobTokenOwned::Star);
            }
        } else if pat[i] == b'?' {
            i += 1;
            tokens.push(GlobTokenOwned::AnyNonSlash);
        } else if pat[i] == b'[' {
            if let Some((close, neg, chars)) = parse_char_class(&pat[i + 1..]) {
                tokens.push(GlobTokenOwned::Class {
                    neg,
                    chars: chars.to_vec(),
                });
                i += 1 + close + 1;
            } else {
                tokens.push(GlobTokenOwned::Literal(b'['));
                i += 1;
            }
        } else {
            tokens.push(GlobTokenOwned::Literal(pat[i]));
            i += 1;
        }
    }
    tokens
}

fn glob_match_tokens(tokens: &[GlobTokenOwned], text: &[u8]) -> bool {
    let m = text.len();
    let mut prev = vec![false; m + 1];
    let mut cur = vec![false; m + 1];
    prev[0] = true;

    for tok in tokens {
        cur.fill(false);
        match tok {
            GlobTokenOwned::DoubleStar => {
                cur[0] = prev[0];
                for j in 1..=m {
                    cur[j] = prev[j] || cur[j - 1];
                }
            }
            GlobTokenOwned::DoubleStarSlash { can_be_empty } => {
                let mut seen_prev = prev[0];
                cur[0] = *can_be_empty && prev[0];
                for j in 1..=m {
                    if *can_be_empty && prev[j] {
                        cur[j] = true;
                    }
                    if prev[j] {
                        seen_prev = true;
                    }
                    if text[j - 1] == b'/' && seen_prev {
                        cur[j] = true;
                    }
                }
            }
            GlobTokenOwned::Star => {
                cur[0] = prev[0];
                for j in 1..=m {
                    cur[j] = prev[j] || (text[j - 1] != b'/' && cur[j - 1]);
                }
            }
            GlobTokenOwned::AnyNonSlash => {
                for j in 1..=m {
                    cur[j] = text[j - 1] != b'/' && prev[j - 1];
                }
            }
            GlobTokenOwned::Class { neg, chars } => {
                for j in 1..=m {
                    cur[j] = text[j - 1] != b'/'
                        && prev[j - 1]
                        && char_class_matches(*neg, chars, text[j - 1]);
                }
            }
            GlobTokenOwned::Literal(b) => {
                for j in 1..=m {
                    cur[j] = text[j - 1] == *b && prev[j - 1];
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    prev[m]
}

fn tokenize_glob_escaped(pat: &[u8]) -> Vec<GlobTokenOwned> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < pat.len() {
        if pat[i] == b'\\' {
            if i + 1 < pat.len() {
                tokens.push(GlobTokenOwned::Literal(pat[i + 1]));
                i += 2;
            } else {
                tokens.push(GlobTokenOwned::Literal(b'\\'));
                i += 1;
            }
        } else if i + 1 < pat.len() && pat[i] == b'*' && pat[i + 1] == b'*' {
            let preceded_by_boundary = i == 0 || pat[i - 1] == b'/';
            while i < pat.len() && pat[i] == b'*' {
                i += 1;
            }
            if i < pat.len() && pat[i] == b'/' {
                i += 1;
                tokens.push(GlobTokenOwned::DoubleStarSlash {
                    can_be_empty: preceded_by_boundary,
                });
            } else {
                tokens.push(GlobTokenOwned::DoubleStar);
            }
        } else if pat[i] == b'*' {
            i += 1;
            if !matches!(
                tokens.last(),
                Some(GlobTokenOwned::Star | GlobTokenOwned::DoubleStar)
            ) {
                tokens.push(GlobTokenOwned::Star);
            }
        } else if pat[i] == b'?' {
            i += 1;
            tokens.push(GlobTokenOwned::AnyNonSlash);
        } else if pat[i] == b'[' {
            if let Some((close, neg, chars)) = parse_char_class(&pat[i + 1..]) {
                tokens.push(GlobTokenOwned::Class {
                    neg,
                    chars: chars.to_vec(),
                });
                i += 1 + close + 1;
            } else {
                tokens.push(GlobTokenOwned::Literal(b'['));
                i += 1;
            }
        } else {
            tokens.push(GlobTokenOwned::Literal(pat[i]));
            i += 1;
        }
    }
    tokens
}

fn has_unescaped_slash(pat: &str) -> bool {
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'/' {
            return true;
        }
        i += 1;
    }
    false
}

fn strip_unescaped_trailing_slash(pat: &str) -> (bool, &str) {
    let bytes = pat.as_bytes();
    if bytes.last() != Some(&b'/') {
        return (false, pat);
    }
    let mut backslashes = 0usize;
    let mut k = bytes.len() - 1;
    while k > 0 && bytes[k - 1] == b'\\' {
        backslashes += 1;
        k -= 1;
    }
    if backslashes % 2 == 1 {
        (false, pat)
    } else {
        (true, &pat[..bytes.len() - 1])
    }
}

fn parse_char_class(rest: &[u8]) -> Option<(usize, bool, &[u8])> {
    let close = rest.iter().position(|&b| b == b']')?;
    let body = &rest[..close];
    if body.is_empty() {
        return None;
    }
    let (neg, chars) = if body[0] == b'!' || body[0] == b'^' {
        (true, &body[1..])
    } else {
        (false, body)
    };
    if chars.is_empty() {
        return None;
    }
    Some((close, neg, chars))
}

fn char_class_matches(neg: bool, chars: &[u8], ch: u8) -> bool {
    let mut found = false;
    let mut i = 0usize;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i + 1] == b'-' {
            if ch >= chars[i] && ch <= chars[i + 2] {
                found = true;
            }
            i += 3;
        } else {
            if ch == chars[i] {
                found = true;
            }
            i += 1;
        }
    }
    if neg { !found } else { found }
}

fn matches_path_or_basename(pat: &GlobPattern, rel_path: &str) -> bool {
    if pat.matches_raw(rel_path) {
        return true;
    }
    if !pat.has_slash {
        let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
        return pat.matches_raw(base);
    }
    false
}

/// Two-pass glob filter set: positive includes first, then `!`-negated excludes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobFilterSet {
    includes: Vec<GlobPattern>,
    excludes: Vec<GlobPattern>,
}

impl GlobFilterSet {
    /// Creates an empty filter set that accepts all paths.
    pub fn new() -> Self {
        Self::default()
    }

    /// Compiles include and `!`-exclude rules.
    pub fn from_patterns(patterns: &[&str]) -> Self {
        let mut set = Self::new();
        for &raw in patterns {
            set.push(raw);
        }
        set
    }

    /// Adds one include or `!`-exclude pattern to the filter set.
    pub fn push(&mut self, raw: &str) {
        if raw.len() > MAX_GLOB_PATTERN_BYTES {
            return;
        }
        let pat = GlobPattern::new(raw);
        if pat.is_negated() {
            self.excludes.push(pat);
        } else {
            self.includes.push(pat);
        }
    }

    /// Returns `true` when `rel_path` passes include rules and matches no exclude rule.
    pub fn allows(&self, rel_path: &str) -> bool {
        let normalized = normalize_slashes(rel_path);
        let included = if self.includes.is_empty() {
            true
        } else {
            self.includes
                .iter()
                .any(|p| matches_path_or_basename(p, &normalized))
        };
        if !included {
            return false;
        }
        !self
            .excludes
            .iter()
            .any(|p| matches_path_or_basename(p, &normalized))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitIgnoreRule {
    base_dir: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
    tokens: Vec<GlobTokenOwned>,
}

/// Ordered `.gitignore` rule set where the last rule that matches wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitIgnoreRules {
    rules: Vec<GitIgnoreRule>,
    truncated: bool,
}

impl GitIgnoreRules {
    /// Creates an empty rule set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when an oversized `.gitignore` file or rule cap stopped parsing.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Parses rules from one `.gitignore` file anchored at `base_dir`.
    pub fn add_gitignore(&mut self, base_dir: &str, content: &str) {
        if content.len() > MAX_GITIGNORE_BYTES || self.rules.len() >= MAX_GITIGNORE_TOTAL_RULES {
            self.truncated = true;
            return;
        }
        let mut clean_base = normalize_slashes(base_dir);
        while let Some(rest) = clean_base.strip_prefix("./") {
            clean_base = rest.to_owned();
        }
        let clean_base = clean_base.trim_matches('/');
        let clean_base = if clean_base == "." {
            String::new()
        } else {
            clean_base.to_owned()
        };
        let body = content.strip_prefix('\u{FEFF}').unwrap_or(content);
        let mut added_here = 0usize;

        for raw_line in body.split('\n') {
            if added_here >= MAX_GITIGNORE_RULES_PER_FILE
                || self.rules.len() >= MAX_GITIGNORE_TOTAL_RULES
            {
                self.truncated = true;
                break;
            }
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let line = trim_unescaped_trailing_spaces(line);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, after_bang) = if let Some(rest) = line.strip_prefix('!') {
                (true, rest)
            } else {
                (false, line)
            };
            if after_bang.is_empty() || after_bang.len() > MAX_GLOB_PATTERN_BYTES {
                continue;
            }
            let (dir_only, pat_no_trailing) = strip_unescaped_trailing_slash(after_bang);
            if pat_no_trailing.is_empty() {
                continue;
            }
            let (anchored, pat_clean) = if let Some(rest) = pat_no_trailing.strip_prefix('/') {
                (true, rest)
            } else {
                (has_unescaped_slash(pat_no_trailing), pat_no_trailing)
            };
            if pat_clean.is_empty() {
                continue;
            }
            self.rules.push(GitIgnoreRule {
                base_dir: clean_base.clone(),
                negated,
                dir_only,
                anchored,
                tokens: tokenize_glob_escaped(pat_clean.as_bytes()),
            });
            added_here += 1;
        }
    }

    /// Returns `true` when the ordered rules ignore `rel_path`.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let normalized = normalize_slashes(rel_path);
        let rel_clean = normalized.trim_start_matches('/').trim_end_matches('/');
        if rel_clean.is_empty() {
            return false;
        }
        let mut ignored = false;
        for rule in &self.rules {
            let scoped = if rule.base_dir.is_empty() {
                rel_clean
            } else if let Some(rest) = rel_clean.strip_prefix(&rule.base_dir)
                && let Some(sub) = rest.strip_prefix('/')
            {
                sub
            } else {
                continue;
            };

            if rule_matches_path(rule, scoped, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn rule_matches_path(rule: &GitIgnoreRule, scoped: &str, is_dir: bool) -> bool {
    if rule.dir_only {
        // Match the directory itself when `is_dir`, plus any ancestor directory of a file path.
        if is_dir && match_scoped_segment(rule, scoped) {
            return true;
        }
        for (idx, b) in scoped.bytes().enumerate() {
            if b == b'/' {
                let ancestor = &scoped[..idx];
                if match_scoped_segment(rule, ancestor) {
                    return true;
                }
            }
        }
        return false;
    }

    if match_scoped_segment(rule, scoped) {
        return true;
    }
    // Positive rules that match files also ignore files inside an ignored parent directory.
    if !rule.negated {
        for (idx, b) in scoped.bytes().enumerate() {
            if b == b'/' && match_scoped_segment(rule, &scoped[..idx]) {
                return true;
            }
        }
    }
    false
}

fn match_scoped_segment(rule: &GitIgnoreRule, candidate: &str) -> bool {
    if rule.anchored {
        return glob_match_tokens(&rule.tokens, candidate.as_bytes());
    }
    if glob_match_tokens(&rule.tokens, candidate.as_bytes()) {
        return true;
    }
    let base = candidate.rsplit('/').next().unwrap_or(candidate);
    glob_match_tokens(&rule.tokens, base.as_bytes())
}

fn trim_unescaped_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut backslashes = 0usize;
        let mut k = end - 1;
        while k > 0 && bytes[k - 1] == b'\\' {
            backslashes += 1;
            k -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &line[..end]
}

/// Returns `true` when `bytes` contains a NUL byte within its first [`BINARY_SNIFF_BYTES`] bytes.
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)];
    probe.contains(&0u8)
}

/// Fuzzy match score and matched character indices for `Goto Anything`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzyMatch {
    pub score: i32,
    pub indices: Vec<usize>,
}

/// Scores `query` as a subsequence of `candidate`. Gives higher scores to prefix and boundary matches.
pub fn score_fuzzy(query: &str, candidate: &str) -> Option<FuzzyMatch> {
    if query.is_empty() {
        return Some(FuzzyMatch {
            score: 0,
            indices: Vec::new(),
        });
    }
    let q_chars: Vec<char> = query.chars().collect();
    let c_chars: Vec<char> = candidate.chars().collect();

    let mut indices = Vec::with_capacity(q_chars.len());
    let mut score = 0i32;
    let mut ci = 0usize;
    let mut prev_match: Option<usize> = None;

    for qc in q_chars {
        let ql = qc.to_ascii_lowercase();
        let mut found = None;
        while ci < c_chars.len() {
            if c_chars[ci].to_ascii_lowercase() == ql {
                found = Some(ci);
                ci += 1;
                break;
            }
            ci += 1;
        }
        let idx = found?;
        let mut bonus = 1i32;
        if idx == 0 {
            bonus += 10;
        } else if matches!(c_chars[idx - 1], '/' | '_' | '-' | '.' | ' ') {
            bonus += 8;
        } else if c_chars[idx].is_ascii_uppercase() && c_chars[idx - 1].is_ascii_lowercase() {
            bonus += 6;
        }
        if prev_match == Some(idx.saturating_sub(1)) {
            bonus += 5;
        }
        if c_chars[idx] == qc {
            bonus += 1;
        }
        score = score.saturating_add(bonus);
        prev_match = Some(idx);
        indices.push(idx);
    }

    let len_penalty = i32::try_from(c_chars.len() / 16).unwrap_or(i32::MAX);
    score = score.saturating_sub(len_penalty);
    Some(FuzzyMatch { score, indices })
}

/// Query options for [`search_buffer`] and two-pass workspace search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub needle: String,
    pub case_sensitive: bool,
    pub max_results: usize,
}

impl SearchQuery {
    /// Creates a case-insensitive literal query capped at `1_000` results.
    pub fn literal(needle: impl Into<String>) -> Self {
        Self {
            needle: needle.into(),
            case_sensitive: false,
            max_results: 1_000,
        }
    }
}

/// Single literal match that [`search_buffer`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchMatch {
    pub line: u64,
    pub range: Range<ByteOffset>,
    pub preview: String,
}

/// Searches a [`TextBuffer`] in one pass with bounded match previews.
pub fn search_buffer(
    buf: &dyn TextBuffer,
    query: &SearchQuery,
) -> Result<Vec<SearchMatch>, BufferError> {
    if query.needle.is_empty() || query.max_results == 0 {
        return Ok(Vec::new());
    }
    let full = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
    Ok(search_str_lines(&full, query, query.max_results))
}

fn search_str_lines(text: &str, query: &SearchQuery, max_matches: usize) -> Vec<SearchMatch> {
    if query.needle.is_empty() || max_matches == 0 {
        return Vec::new();
    }
    let needle_owned = if query.case_sensitive {
        String::new()
    } else {
        query.needle.to_lowercase()
    };
    let needle_cmp = if query.case_sensitive {
        query.needle.as_str()
    } else {
        needle_owned.as_str()
    };

    let mut matches = Vec::new();
    let mut byte_base = 0u64;
    for (idx, line) in text.split('\n').enumerate() {
        let line_no = (idx + 1) as u64;
        let lowered;
        let haystack: &str = if query.case_sensitive {
            line
        } else {
            lowered = line.to_lowercase();
            lowered.as_str()
        };
        let mut offset = 0usize;
        while let Some(pos) = haystack[offset..].find(needle_cmp) {
            let start_in_line = offset + pos;
            let end_in_line = start_in_line.saturating_add(query.needle.len());
            let exact_valid = query.case_sensitive
                || (line.is_ascii() && query.needle.is_ascii())
                || (line.len() == haystack.len()
                    && end_in_line <= line.len()
                    && line.is_char_boundary(start_in_line)
                    && line.is_char_boundary(end_in_line)
                    && line[start_in_line..end_in_line].to_lowercase() == needle_cmp);
            if exact_valid {
                let abs_start = byte_base.saturating_add(start_in_line as u64);
                let abs_end = byte_base.saturating_add(end_in_line as u64);
                matches.push(SearchMatch {
                    line: line_no,
                    range: ByteOffset(abs_start)..ByteOffset(abs_end),
                    preview: bounded_preview(line, start_in_line, end_in_line),
                });
            } else {
                let approx = if haystack.is_empty() {
                    0
                } else {
                    (start_in_line.saturating_mul(line.len())) / haystack.len()
                };
                matches.push(SearchMatch {
                    line: line_no,
                    range: ByteOffset(byte_base)
                        ..ByteOffset(byte_base.saturating_add(line.len() as u64)),
                    preview: bounded_preview(
                        line,
                        approx,
                        approx.saturating_add(query.needle.len()).min(line.len()),
                    ),
                });
            }
            if matches.len() >= max_matches {
                return matches;
            }
            offset += pos + needle_cmp.len().max(1);
        }
        byte_base = byte_base
            .saturating_add(line.len() as u64)
            .saturating_add(1);
    }

    matches
}

fn bounded_preview(line: &str, match_start: usize, match_end: usize) -> String {
    if line.len() <= MAX_SEARCH_PREVIEW_BYTES {
        return line.to_owned();
    }
    let ms = match_start.min(line.len());
    let me = match_end.clamp(ms, line.len());
    let context = MAX_SEARCH_PREVIEW_BYTES / 2;
    let mut start = ms.saturating_sub(context);
    let mut end = start
        .saturating_add(MAX_SEARCH_PREVIEW_BYTES)
        .min(line.len());
    if end < me {
        end = me.min(line.len());
        start = end.saturating_sub(MAX_SEARCH_PREVIEW_BYTES);
    }
    while start < end && !line.is_char_boundary(start) {
        start += 1;
    }
    while end > start && !line.is_char_boundary(end) {
        end -= 1;
    }
    line[start..end].to_owned()
}

/// Configuration for two-pass [`search_workspace_source`] and [`search_workspace_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSearchConfig {
    pub query: SearchQuery,
    pub filters: GlobFilterSet,
    pub respect_gitignore: bool,
    pub include_hidden: bool,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_matches_per_file: usize,
    pub max_concurrency: usize,
    pub max_files: usize,
}

impl Default for WorkspaceSearchConfig {
    fn default() -> Self {
        Self {
            query: SearchQuery::literal(""),
            filters: GlobFilterSet::new(),
            respect_gitignore: true,
            include_hidden: false,
            max_file_bytes: 4 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_matches_per_file: 200,
            max_concurrency: 4,
            max_files: 100_000,
        }
    }
}

/// Candidate entry from pass 1 enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceCandidate {
    pub rel_path: String,
    pub size_bytes: u64,
    pub is_symlink: bool,
}

/// Pass 1 enumeration output from a [`WorkspaceSearchSource`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceWalkResult {
    pub candidates: Vec<WorkspaceCandidate>,
    pub gitignore_files: Vec<(String, String)>,
    pub skipped_symlinks: usize,
    pub truncated_files: bool,
}

/// Result of a capped file read from a [`WorkspaceSearchSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceFileRead {
    Bytes(Vec<u8>),
    Oversize,
    SkippedSymlink,
    SkippedNonRegular,
    NotFoundOrDenied,
}

/// Error that a [`WorkspaceSearchSource`] returns during walk or read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WorkspaceSearchError {
    #[error("workspace source error: {0}")]
    Source(String),
}

/// File source interface independent of the host (keeps `srx-editor` pure and `wasm32`-clean).
pub trait WorkspaceSearchSource: Send + Sync {
    fn walk_candidates(
        &self,
        max_files: usize,
    ) -> Result<WorkspaceWalkResult, WorkspaceSearchError>;
    fn read_file_capped(&self, rel_path: &str, max_bytes: u64) -> WorkspaceFileRead;
}

/// Borrowed in-memory file entry for headless search and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceEntry<'a> {
    pub rel_path: &'a str,
    pub bytes: &'a [u8],
}

/// In-memory [`WorkspaceSearchSource`] over borrowed entries.
#[derive(Debug, Clone)]
pub struct InMemoryWorkspaceSource<'a> {
    entries: &'a [WorkspaceEntry<'a>],
    gitignores: &'a [(&'a str, &'a str)],
}

impl<'a> InMemoryWorkspaceSource<'a> {
    /// Creates an in-memory workspace source.
    pub const fn new(
        entries: &'a [WorkspaceEntry<'a>],
        gitignores: &'a [(&'a str, &'a str)],
    ) -> Self {
        Self {
            entries,
            gitignores,
        }
    }
}

impl WorkspaceSearchSource for InMemoryWorkspaceSource<'_> {
    fn walk_candidates(
        &self,
        max_files: usize,
    ) -> Result<WorkspaceWalkResult, WorkspaceSearchError> {
        let truncated_files = self.entries.len() > max_files;
        let candidates = self
            .entries
            .iter()
            .take(max_files)
            .map(|e| WorkspaceCandidate {
                rel_path: normalize_slashes(e.rel_path)
                    .trim_start_matches('/')
                    .to_owned(),
                size_bytes: e.bytes.len() as u64,
                is_symlink: false,
            })
            .collect();
        let gitignore_files = self
            .gitignores
            .iter()
            .map(|&(dir, content)| (normalize_slashes(dir), content.to_owned()))
            .collect();
        Ok(WorkspaceWalkResult {
            candidates,
            gitignore_files,
            skipped_symlinks: 0,
            truncated_files,
        })
    }

    fn read_file_capped(&self, rel_path: &str, max_bytes: u64) -> WorkspaceFileRead {
        let target_norm = normalize_slashes(rel_path);
        let target = target_norm.trim_start_matches('/');
        let Some(entry) = self
            .entries
            .iter()
            .find(|e| normalize_slashes(e.rel_path).trim_start_matches('/') == target)
        else {
            return WorkspaceFileRead::NotFoundOrDenied;
        };
        if (entry.bytes.len() as u64) > max_bytes {
            return WorkspaceFileRead::Oversize;
        }
        WorkspaceFileRead::Bytes(entry.bytes.to_vec())
    }
}

/// One match from workspace search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSearchMatch {
    pub rel_path: String,
    pub line: u64,
    pub range: Range<ByteOffset>,
    pub preview: String,
}

/// Counters for a workspace search run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceSearchStats {
    pub candidates_seen: usize,
    pub files_scanned: usize,
    pub bytes_read: u64,
    pub skipped_hidden: usize,
    pub skipped_gitignore: usize,
    pub skipped_filter: usize,
    pub skipped_symlinks: usize,
    pub skipped_non_regular: usize,
    pub skipped_oversize: usize,
    pub skipped_binary: usize,
    pub skipped_non_utf8: usize,
    pub skipped_unreadable: usize,
    pub truncated: bool,
}

/// Complete output from workspace search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceSearchReport {
    pub matches: Vec<WorkspaceSearchMatch>,
    pub stats: WorkspaceSearchStats,
}

/// Runs two-pass workspace search with `!`-excludes over borrowed in-memory entries.
pub fn search_workspace_entries(
    entries: &[WorkspaceEntry<'_>],
    gitignores: &[(&str, &str)],
    config: &WorkspaceSearchConfig,
) -> WorkspaceSearchReport {
    let source = InMemoryWorkspaceSource::new(entries, gitignores);
    search_workspace_source(&source, config).unwrap_or_default()
}

/// Runs two-pass workspace search with `!`-excludes and bounded concurrency over a [`WorkspaceSearchSource`].
pub fn search_workspace_source(
    source: &dyn WorkspaceSearchSource,
    config: &WorkspaceSearchConfig,
) -> Result<WorkspaceSearchReport, WorkspaceSearchError> {
    let mut stats = WorkspaceSearchStats::default();
    if config.query.needle.is_empty()
        || config.query.max_results == 0
        || config.max_files == 0
        || config.max_matches_per_file == 0
    {
        return Ok(WorkspaceSearchReport {
            matches: Vec::new(),
            stats,
        });
    }

    let walk = source.walk_candidates(config.max_files)?;
    stats.skipped_symlinks = walk.skipped_symlinks;
    stats.truncated = walk.truncated_files;

    let mut ignore_rules = GitIgnoreRules::new();
    if config.respect_gitignore {
        let mut sorted_gi = walk.gitignore_files;
        sorted_gi.sort_by(|a, b| a.0.cmp(&b.0));
        for (dir, content) in sorted_gi {
            ignore_rules.add_gitignore(&dir, &content);
        }
    }

    // Pass 1: filter candidate paths deterministically before reading file bytes.
    let mut filtered: Vec<WorkspaceCandidate> = Vec::new();
    for cand in walk.candidates {
        stats.candidates_seen += 1;
        let rel = normalize_slashes(&cand.rel_path);
        let rel_clean = rel.trim_start_matches('/');
        if cand.is_symlink {
            stats.skipped_symlinks += 1;
            continue;
        }
        if has_unsafe_rel_path(rel_clean) {
            stats.skipped_filter += 1;
            continue;
        }
        if is_git_dir_path(rel_clean) {
            stats.skipped_hidden += 1;
            continue;
        }
        if !config.include_hidden && has_hidden_component(rel_clean) {
            stats.skipped_hidden += 1;
            continue;
        }
        if config.respect_gitignore && ignore_rules.is_ignored(rel_clean, false) {
            stats.skipped_gitignore += 1;
            continue;
        }
        if !config.filters.allows(rel_clean) {
            stats.skipped_filter += 1;
            continue;
        }
        if cand.size_bytes > config.max_file_bytes {
            stats.skipped_oversize += 1;
            continue;
        }
        filtered.push(WorkspaceCandidate {
            rel_path: rel_clean.to_owned(),
            size_bytes: cand.size_bytes,
            is_symlink: false,
        });
    }
    filtered.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    // Pass 2: bounded parallel scan with atomic byte limits.
    let workers = config
        .max_concurrency
        .clamp(1, 8)
        .min(filtered.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let reserved_bytes = AtomicU64::new(0);
    let truncated_flag = AtomicUsize::new(usize::from(stats.truncated));

    let worker_results: Vec<(Vec<WorkspaceSearchMatch>, WorkspaceSearchStats)> = {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if workers <= 1 {
                vec![scan_worker(
                    source,
                    &filtered,
                    config,
                    &next_idx,
                    &reserved_bytes,
                    &truncated_flag,
                )]
            } else {
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        handles.push(scope.spawn(|| {
                            scan_worker(
                                source,
                                &filtered,
                                config,
                                &next_idx,
                                &reserved_bytes,
                                &truncated_flag,
                            )
                        }));
                    }
                    let mut joined = Vec::with_capacity(handles.len());
                    for h in handles {
                        let res = h.join().map_err(|_| {
                            WorkspaceSearchError::Source("search worker panicked".to_owned())
                        })?;
                        joined.push(res);
                    }
                    Ok::<_, WorkspaceSearchError>(joined)
                })?
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = workers;
            vec![scan_worker(
                source,
                &filtered,
                config,
                &next_idx,
                &reserved_bytes,
                &truncated_flag,
            )]
        }
    };

    let mut all_matches = Vec::new();
    for (part_matches, part_stats) in worker_results {
        all_matches.extend(part_matches);
        stats.files_scanned += part_stats.files_scanned;
        stats.bytes_read = stats.bytes_read.saturating_add(part_stats.bytes_read);
        stats.skipped_symlinks += part_stats.skipped_symlinks;
        stats.skipped_non_regular += part_stats.skipped_non_regular;
        stats.skipped_oversize += part_stats.skipped_oversize;
        stats.skipped_binary += part_stats.skipped_binary;
        stats.skipped_non_utf8 += part_stats.skipped_non_utf8;
        stats.skipped_unreadable += part_stats.skipped_unreadable;
    }

    all_matches.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.range.start.0.cmp(&b.range.start.0))
            .then_with(|| a.range.end.0.cmp(&b.range.end.0))
    });

    if all_matches.len() > config.query.max_results {
        all_matches.truncate(config.query.max_results);
        stats.truncated = true;
    } else if truncated_flag.load(Ordering::Relaxed) != 0 {
        stats.truncated = true;
    }

    Ok(WorkspaceSearchReport {
        matches: all_matches,
        stats,
    })
}

fn scan_worker(
    source: &dyn WorkspaceSearchSource,
    candidates: &[WorkspaceCandidate],
    config: &WorkspaceSearchConfig,
    next_idx: &AtomicUsize,
    reserved_bytes: &AtomicU64,
    truncated_flag: &AtomicUsize,
) -> (Vec<WorkspaceSearchMatch>, WorkspaceSearchStats) {
    let mut matches = Vec::new();
    let mut stats = WorkspaceSearchStats::default();
    let per_file_cap = config.max_matches_per_file.min(config.query.max_results);
    if per_file_cap == 0 {
        return (matches, stats);
    }

    let match_cap = config.query.max_results;
    let prune_at = match_cap.saturating_mul(2).max(256);

    loop {
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= candidates.len() {
            break;
        }
        let cand = &candidates[idx];
        let reserve = cand.size_bytes.min(config.max_file_bytes);
        if !try_reserve_bytes(reserved_bytes, reserve, config.max_total_bytes) {
            truncated_flag.store(1, Ordering::Relaxed);
            continue;
        }

        let bytes = match source.read_file_capped(&cand.rel_path, config.max_file_bytes) {
            WorkspaceFileRead::Bytes(b) => b,
            WorkspaceFileRead::Oversize => {
                reserved_bytes.fetch_sub(reserve, Ordering::Relaxed);
                stats.skipped_oversize += 1;
                continue;
            }
            WorkspaceFileRead::SkippedSymlink => {
                reserved_bytes.fetch_sub(reserve, Ordering::Relaxed);
                stats.skipped_symlinks += 1;
                continue;
            }
            WorkspaceFileRead::SkippedNonRegular => {
                reserved_bytes.fetch_sub(reserve, Ordering::Relaxed);
                stats.skipped_non_regular += 1;
                continue;
            }
            WorkspaceFileRead::NotFoundOrDenied => {
                reserved_bytes.fetch_sub(reserve, Ordering::Relaxed);
                stats.skipped_unreadable += 1;
                continue;
            }
        };

        let actual_len = bytes.len() as u64;
        if actual_len > config.max_file_bytes {
            reserved_bytes.fetch_sub(reserve, Ordering::Relaxed);
            stats.skipped_oversize += 1;
            continue;
        }
        if actual_len > reserve {
            let extra = actual_len - reserve;
            if !try_reserve_bytes(reserved_bytes, extra, config.max_total_bytes) {
                reserved_bytes.fetch_sub(reserve, Ordering::Relaxed);
                truncated_flag.store(1, Ordering::Relaxed);
                continue;
            }
        } else if actual_len < reserve {
            reserved_bytes.fetch_sub(reserve - actual_len, Ordering::Relaxed);
        }

        if is_likely_binary(&bytes) {
            reserved_bytes.fetch_sub(actual_len, Ordering::Relaxed);
            stats.skipped_binary += 1;
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            reserved_bytes.fetch_sub(actual_len, Ordering::Relaxed);
            stats.skipped_non_utf8 += 1;
            continue;
        };

        stats.files_scanned += 1;
        stats.bytes_read = stats.bytes_read.saturating_add(actual_len);
        for m in search_str_lines(text, &config.query, per_file_cap) {
            matches.push(WorkspaceSearchMatch {
                rel_path: cand.rel_path.clone(),
                line: m.line,
                range: m.range,
                preview: m.preview,
            });
        }
        if matches.len() > prune_at {
            matches.sort_by(|a, b| {
                a.rel_path
                    .cmp(&b.rel_path)
                    .then_with(|| a.line.cmp(&b.line))
                    .then_with(|| a.range.start.0.cmp(&b.range.start.0))
                    .then_with(|| a.range.end.0.cmp(&b.range.end.0))
            });
            matches.truncate(match_cap);
            truncated_flag.store(1, Ordering::Relaxed);
        }
    }

    (matches, stats)
}

fn try_reserve_bytes(counter: &AtomicU64, amount: u64, limit: u64) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(amount) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn is_git_dir_path(rel_clean: &str) -> bool {
    rel_clean
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(".git"))
}

fn has_unsafe_rel_path(rel_clean: &str) -> bool {
    if rel_clean.is_empty()
        || rel_clean.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
    {
        return true;
    }
    let bytes = rel_clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    rel_clean.split('/').any(|seg| seg == "..")
}

fn has_hidden_component(rel_clean: &str) -> bool {
    rel_clean.split('/').any(|seg| seg.starts_with('.'))
}

/// Default memory budget for [`QuickOpenPathArena`] (`16 MiB` Desktop).
pub const DEFAULT_QUICK_OPEN_ARENA_BYTES: usize = 16 * 1024 * 1024;

/// Compact ranked entry returned by [`QuickOpenPathArena::rank_top_k`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickOpenHit {
    pub path: String,
    pub score: i32,
    pub indices: Vec<usize>,
}

/// Bounded packed string arena for `100,000`-file `Goto Anything` ranking (`wasm32`-clean).
#[derive(Debug, Clone)]
pub struct QuickOpenPathArena {
    blob: String,
    spans: Vec<(u32, u32)>,
    max_bytes: usize,
}

impl Default for QuickOpenPathArena {
    fn default() -> Self {
        Self::new()
    }
}

impl QuickOpenPathArena {
    /// Creates an empty arena capped at [`DEFAULT_QUICK_OPEN_ARENA_BYTES`].
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_QUICK_OPEN_ARENA_BYTES)
    }

    /// Creates an empty arena capped at `max_bytes`.
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            blob: String::new(),
            spans: Vec::new(),
            max_bytes,
        }
    }

    /// Appends one workspace-relative path if within the byte budget.
    pub fn push_path(&mut self, rel_path: &str) -> bool {
        let needed = self.blob.len().saturating_add(rel_path.len());
        if needed > self.max_bytes {
            return false;
        }
        let Ok(start) = u32::try_from(self.blob.len()) else {
            return false;
        };
        let Ok(len) = u32::try_from(rel_path.len()) else {
            return false;
        };
        self.blob.push_str(rel_path);
        self.spans.push((start, len));
        true
    }

    /// Returns the number of stored paths.
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Returns total packed UTF-8 bytes stored.
    pub fn bytes_used(&self) -> usize {
        self.blob.len()
    }

    /// Clears all stored paths without releasing arena capacity.
    pub fn clear(&mut self) {
        self.blob.clear();
        self.spans.clear();
    }

    /// Ranks stored paths against `query` using [`score_fuzzy`] and returns the top `k` hits.
    pub fn rank_top_k(&self, query: &str, k: usize) -> Vec<QuickOpenHit> {
        if k == 0 {
            return Vec::new();
        }
        let query_ascii = query.is_ascii();
        let query_bytes = query.as_bytes();
        let mut hits = Vec::new();
        for &(start, len) in &self.spans {
            let s = start as usize;
            let e = s + len as usize;
            let candidate = &self.blob[s..e];
            if query_ascii
                && candidate.is_ascii()
                && !ascii_subsequence_ci(query_bytes, candidate.as_bytes())
            {
                continue;
            }
            if let Some(m) = score_fuzzy(query, candidate) {
                hits.push(QuickOpenHit {
                    path: candidate.to_owned(),
                    score: m.score,
                    indices: m.indices,
                });
            }
        }
        hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
        hits.truncate(k);
        hits
    }
}

fn ascii_subsequence_ci(query: &[u8], candidate: &[u8]) -> bool {
    let mut qi = 0usize;
    for &cb in candidate {
        if qi >= query.len() {
            return true;
        }
        if cb.eq_ignore_ascii_case(&query[qi]) {
            qi += 1;
        }
    }
    qi >= query.len()
}

#[cfg(test)]
mod search_hardening_tests {
    use super::*;

    #[test]
    fn workspace_search_blocks_case_insensitive_git_traversal_and_bidi_paths() {
        let entries = [
            WorkspaceEntry {
                rel_path: ".GIT/config",
                bytes: b"needle",
            },
            WorkspaceEntry {
                rel_path: "sub/.Git/HEAD",
                bytes: b"needle",
            },
            WorkspaceEntry {
                rel_path: "../escape.txt",
                bytes: b"needle",
            },
            WorkspaceEntry {
                rel_path: "C:/Windows/secret.txt",
                bytes: b"needle",
            },
            WorkspaceEntry {
                rel_path: "src/bad\u{202E}name.rs",
                bytes: b"needle",
            },
            WorkspaceEntry {
                rel_path: "src/ok.rs",
                bytes: b"needle",
            },
        ];
        let cfg = WorkspaceSearchConfig {
            query: SearchQuery::literal("needle"),
            include_hidden: true,
            ..WorkspaceSearchConfig::default()
        };
        let report = search_workspace_entries(&entries, &[], &cfg);
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].rel_path, "src/ok.rs");
        assert_eq!(report.stats.skipped_hidden, 2);
        assert_eq!(report.stats.skipped_filter, 3);
    }
}
