//! TextMate/LSP snippet expansion and passive Vim/Emacs modeline parsing (`FF-150`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean. Modelines parse only
//! passive display settings and never execute commands.

use std::collections::BTreeMap;
use std::ops::Range;

/// Maximum permitted `tab_size` accepted from a modeline.
pub const MAX_MODELINE_TAB_SIZE: usize = 16;
/// Maximum lines checked at top/bottom of a file for modelines.
pub const MAX_MODELINE_SCAN_LINES: usize = 5;
/// Maximum line length scanned for a passive modeline (`1 KiB`).
pub const MAX_MODELINE_LINE_BYTES: usize = 1_024;
/// Maximum snippet template length processed (`16 KiB`).
pub const MAX_SNIPPET_TEMPLATE_BYTES: usize = 16 * 1024;
/// Maximum expanded snippet byte length (`64 KiB`).
pub const MAX_SNIPPET_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum distinct tabstops tracked inside one snippet.
pub const MAX_SNIPPET_TABSTOPS: usize = 64;
/// Maximum mirror ranges tracked per tabstop.
pub const MAX_SNIPPET_RANGES_PER_STOP: usize = 64;
/// Maximum choice items parsed for a `${n|a,b|}` placeholder.
pub const MAX_SNIPPET_CHOICES: usize = 32;

fn is_invisible_or_control_modeline(c: char) -> bool {
    (c.is_control() && c != '\t')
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
}

fn push_capped(out: &mut String, s: &str, max_bytes: usize) -> usize {
    let rem = max_bytes.saturating_sub(out.len());
    if rem == 0 {
        return 0;
    }
    if s.len() <= rem {
        out.push_str(s);
        return s.len();
    }
    let mut end = rem;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(&s[..end]);
    end
}

/// One expanded snippet tabstop placeholder or linked mirror occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZedSnippetTabstop {
    pub index: u32,
    pub ranges: Vec<Range<usize>>,
    pub choices: Vec<String>,
}

/// Interactive state produced by expanding a snippet template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZedExpandedSnippet {
    pub text: String,
    pub tabstops: Vec<ZedSnippetTabstop>,
    pub active_pos: usize,
}

impl ZedExpandedSnippet {
    /// Returns the active tabstop, or `None` when none exist.
    pub fn active_tabstop(&self) -> Option<&ZedSnippetTabstop> {
        self.tabstops.get(self.active_pos)
    }

    /// Advances to the next tabstop (`$0` last). Returns `None` at the end.
    pub fn next_tabstop(&mut self) -> Option<&ZedSnippetTabstop> {
        if self.active_pos + 1 < self.tabstops.len() {
            self.active_pos += 1;
            self.tabstops.get(self.active_pos)
        } else {
            None
        }
    }

    /// Moves back to the previous tabstop. Returns `None` at the first stop.
    pub fn prev_tabstop(&mut self) -> Option<&ZedSnippetTabstop> {
        if self.active_pos > 0 {
            self.active_pos -= 1;
            self.tabstops.get(self.active_pos)
        } else {
            None
        }
    }

    /// Replaces the active tabstop and all linked mirror occurrences with `replacement`.
    pub fn apply_active_edit(&mut self, replacement: &str) -> bool {
        let Some(stop) = self.tabstops.get(self.active_pos) else {
            return false;
        };
        let target_ranges = stop.ranges.clone();
        if target_ranges.is_empty() {
            return false;
        }
        let mut sorted = target_ranges.clone();
        sorted.sort_by_key(|r| r.start);

        let mut prev_end = 0usize;
        let mut projected = self.text.len();
        for r in &sorted {
            if r.start > r.end
                || r.end > self.text.len()
                || r.start < prev_end
                || !self.text.is_char_boundary(r.start)
                || !self.text.is_char_boundary(r.end)
            {
                return false;
            }
            let removed = r.end - r.start;
            projected = match projected
                .checked_sub(removed)
                .and_then(|n| n.checked_add(replacement.len()))
            {
                Some(n) if n <= MAX_SNIPPET_OUTPUT_BYTES => n,
                _ => return false,
            };
            prev_end = r.end;
        }

        // Apply edits back-to-front so earlier offsets stay valid.
        for r in sorted.iter().rev() {
            self.text.replace_range(r.clone(), replacement);
        }

        // Shift all stored ranges to reflect cumulative byte deltas.
        let new_len = replacement.len();
        let active_idx = self.active_pos;
        let active_stop_num = self.tabstops[active_idx].index;

        let map_offset = |off: usize, is_end: bool| -> usize {
            let mut delta: isize = 0;
            for r in &sorted {
                if r.end < off || (is_end && r.end == off) {
                    delta += new_len as isize - (r.end - r.start) as isize;
                } else if r.start < off && off < r.end {
                    let pos = (off - r.start).min(new_len);
                    return (r.start as isize + delta + pos as isize).max(0) as usize;
                }
            }
            (off as isize + delta).max(0) as usize
        };

        for ts in &mut self.tabstops {
            if ts.index == active_stop_num {
                let mut updated = Vec::with_capacity(sorted.len());
                let mut delta: isize = 0;
                for r in &sorted {
                    let s = (r.start as isize + delta).max(0) as usize;
                    updated.push(s..s + new_len);
                    delta += new_len as isize - (r.end - r.start) as isize;
                }
                ts.ranges = updated;
            } else {
                ts.ranges = ts
                    .ranges
                    .iter()
                    .map(|r| map_offset(r.start, false)..map_offset(r.end, true))
                    .collect();
            }
        }
        true
    }
}

/// Parses and expands a TextMate/LSP snippet template (`$1`, `$0`, `${1:default}`, `${1|a,b|}`).
pub fn parse_and_expand_snippet(template: &str) -> ZedExpandedSnippet {
    let bounded = if template.len() > MAX_SNIPPET_TEMPLATE_BYTES {
        let mut end = MAX_SNIPPET_TEMPLATE_BYTES;
        while end > 0 && !template.is_char_boundary(end) {
            end -= 1;
        }
        &template[..end]
    } else {
        template
    };
    let mut text = String::with_capacity(bounded.len().min(MAX_SNIPPET_OUTPUT_BYTES));
    let mut stops: BTreeMap<u32, (Vec<Range<usize>>, Vec<String>)> = BTreeMap::new();
    let mut defaults: BTreeMap<u32, String> = BTreeMap::new();
    let chars: Vec<(usize, char)> = bounded.char_indices().collect();
    let mut i = 0usize;

    while i < chars.len() && text.len() < MAX_SNIPPET_OUTPUT_BYTES {
        let (_, ch) = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1].1;
            if matches!(next, '$' | '}' | '\\' | ',') {
                if text.len().saturating_add(next.len_utf8()) <= MAX_SNIPPET_OUTPUT_BYTES {
                    text.push(next);
                }
                i += 2;
                continue;
            }
        }
        if ch == '$' && i + 1 < chars.len() {
            let next = chars[i + 1].1;
            if next.is_ascii_digit() {
                let mut j = i + 1;
                let mut num_str = String::new();
                while j < chars.len() && chars[j].1.is_ascii_digit() {
                    if num_str.len() < 10 {
                        num_str.push(chars[j].1);
                    } else {
                        num_str.clear();
                        while j < chars.len() && chars[j].1.is_ascii_digit() {
                            j += 1;
                        }
                        break;
                    }
                    j += 1;
                }
                if let Ok(index) = num_str.parse::<u32>() {
                    let start = text.len();
                    if let Some(def) = defaults.get(&index) {
                        let _ = push_capped(&mut text, def, MAX_SNIPPET_OUTPUT_BYTES);
                    }
                    let end = text.len();
                    if stops.contains_key(&index) || stops.len() < MAX_SNIPPET_TABSTOPS {
                        let entry = stops.entry(index).or_default();
                        if entry.0.len() < MAX_SNIPPET_RANGES_PER_STOP {
                            entry.0.push(start..end);
                        }
                    }
                    i = j;
                    continue;
                }
            } else if next == '{'
                && let Some(close_idx) = find_matching_brace(&chars, i + 1)
            {
                let inner_start = chars[i + 2].0;
                let inner_end = chars[close_idx].0;
                let inner = &bounded[inner_start..inner_end];
                if let Some((index, body, choices)) = parse_braced_placeholder(inner) {
                    let start = text.len();
                    let effective_body = if body.is_empty() {
                        defaults.get(&index).cloned().unwrap_or_default()
                    } else {
                        body
                    };
                    let _ = push_capped(&mut text, &effective_body, MAX_SNIPPET_OUTPUT_BYTES);
                    let end = text.len();
                    if !effective_body.is_empty()
                        && (defaults.contains_key(&index) || defaults.len() < MAX_SNIPPET_TABSTOPS)
                    {
                        defaults.entry(index).or_insert(effective_body);
                    }
                    if stops.contains_key(&index) || stops.len() < MAX_SNIPPET_TABSTOPS {
                        let entry = stops.entry(index).or_default();
                        if entry.0.len() < MAX_SNIPPET_RANGES_PER_STOP {
                            entry.0.push(start..end);
                        }
                        if entry.1.is_empty() && !choices.is_empty() {
                            entry.1 = choices;
                        }
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
        }
        if text.len().saturating_add(ch.len_utf8()) > MAX_SNIPPET_OUTPUT_BYTES {
            break;
        }
        text.push(ch);
        i += 1;
    }

    let mut tabstops = Vec::with_capacity(stops.len());
    let mut final_stop = None;
    for (index, (ranges, choices)) in stops {
        let stop = ZedSnippetTabstop {
            index,
            ranges,
            choices,
        };
        if index == 0 {
            final_stop = Some(stop);
        } else {
            tabstops.push(stop);
        }
    }
    if let Some(s0) = final_stop {
        tabstops.push(s0);
    }

    ZedExpandedSnippet {
        text,
        tabstops,
        active_pos: 0,
    }
}

fn find_matching_brace(chars: &[(usize, char)], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < chars.len() {
        let (_, ch) = chars[i];
        if ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn parse_braced_placeholder(inner: &str) -> Option<(u32, String, Vec<String>)> {
    let digits_end = inner.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_end == 0 {
        return None;
    }
    let index = inner[..digits_end].parse::<u32>().ok()?;
    let rest = &inner[digits_end..];
    if rest.is_empty() {
        return Some((index, String::new(), Vec::new()));
    }
    if let Some(default_val) = rest.strip_prefix(':') {
        return Some((index, unescape_snippet_text(default_val, false), Vec::new()));
    }
    if let Some(choice_inner) = rest.strip_prefix('|').and_then(|s| s.strip_suffix('|')) {
        let choices = split_snippet_choices(choice_inner);
        let first = choices.first().cloned().unwrap_or_default();
        return Some((index, first, choices));
    }
    None
}

fn unescape_snippet_text(input: &str, unescape_comma: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(&next) = chars.peek()
            && (matches!(next, '$' | '}' | '\\') || (unescape_comma && next == ','))
        {
            out.push(next);
            let _ = chars.next();
            continue;
        }
        out.push(ch);
    }
    out
}

fn split_snippet_choices(input: &str) -> Vec<String> {
    let mut choices = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(&next) = chars.peek()
            && matches!(next, ',' | '\\' | '$' | '}')
        {
            cur.push(next);
            let _ = chars.next();
            continue;
        }
        if ch == ',' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                choices.push(trimmed.to_owned());
                if choices.len() >= MAX_SNIPPET_CHOICES {
                    return choices;
                }
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() && choices.len() < MAX_SNIPPET_CHOICES {
        choices.push(trimmed.to_owned());
    }
    choices
}

/// Passive display settings parsed from Vim or Emacs modelines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelineSettings {
    pub tab_size: Option<usize>,
    pub hard_tabs: Option<bool>,
    pub language: Option<String>,
    pub soft_wrap: Option<bool>,
}

/// Parses Vim and Emacs modelines from the top and bottom lines of a file.
///
/// Only accepts passive display properties (`tab_size`, `hard_tabs`, `language`, `soft_wrap`).
/// Ignores all executable or security-sensitive options.
pub fn parse_modeline(head_lines: &[&str], tail_lines: &[&str]) -> ModelineSettings {
    let mut out = ModelineSettings::default();
    for line in head_lines
        .iter()
        .take(MAX_MODELINE_SCAN_LINES)
        .chain(tail_lines.iter().rev().take(MAX_MODELINE_SCAN_LINES))
    {
        if line.len() > MAX_MODELINE_LINE_BYTES
            || line.chars().any(is_invisible_or_control_modeline)
        {
            continue;
        }
        if !parse_emacs_modeline(line, &mut out) {
            parse_vim_modeline(line, &mut out);
        }
    }
    out
}

fn parse_emacs_modeline(line: &str, out: &mut ModelineSettings) -> bool {
    let Some(start) = line.find("-*-") else {
        return false;
    };
    let rest = &line[start + 3..];
    let Some(end) = rest.find("-*-") else {
        return false;
    };
    let body = rest[..end].trim();
    if body.is_empty() {
        return true;
    }
    if !body.contains(':') {
        let lang = sanitize_lang_token(body);
        if let Some(l) = lang {
            out.language = Some(l);
        }
        return true;
    }
    for pair in body.split(';') {
        let Some((raw_k, raw_v)) = pair.split_once(':') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val = raw_v.trim();
        match key.as_str() {
            "mode" => {
                if let Some(l) = sanitize_lang_token(val) {
                    out.language = Some(l);
                }
            }
            "tab-width" => {
                if let Some(n) = parse_strict_tab_size(val) {
                    out.tab_size = Some(n);
                }
            }
            "indent-tabs-mode" => match val.to_ascii_lowercase().as_str() {
                "nil" | "false" => out.hard_tabs = Some(false),
                "t" | "true" => out.hard_tabs = Some(true),
                _ => {}
            },
            "word-wrap" => {
                if val.eq_ignore_ascii_case("t") {
                    out.soft_wrap = Some(true);
                } else if val.eq_ignore_ascii_case("nil") {
                    out.soft_wrap = Some(false);
                }
            }
            _ => {}
        }
    }
    true
}

fn parse_strict_tab_size(val: &str) -> Option<usize> {
    if val.is_empty()
        || val.len() > 2
        || val.starts_with('0')
        || !val.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n = val.parse::<usize>().ok()?;
    (1..=MAX_MODELINE_TAB_SIZE).contains(&n).then_some(n)
}

fn find_vim_modeline_marker(line: &str) -> Option<usize> {
    let markers = ["vim:", "vi:", "ex:"];
    let mut best: Option<usize> = None;
    for marker in markers {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(marker) {
            let pos = start + rel;
            let boundary_ok =
                pos == 0 || matches!(line.as_bytes().get(pos - 1), Some(b' ' | b'\t'));
            if boundary_ok {
                best = Some(best.map_or(pos, |cur| cur.min(pos)));
                break;
            }
            start = pos + marker.len();
        }
    }
    best
}

fn parse_vim_modeline(line: &str, out: &mut ModelineSettings) {
    let Some(pos) = find_vim_modeline_marker(line) else {
        return;
    };
    let after_colon = match line[pos..].split_once(':') {
        Some((_, rest)) => rest,
        None => return,
    };
    // Support both `vim: set ts=4 et:` and `vim: ts=4 et`.
    let trimmed = after_colon.trim();
    let body = if let Some(rest) = trimmed
        .strip_prefix("set ")
        .or_else(|| trimmed.strip_prefix("se "))
    {
        rest.split(':').next().unwrap_or(rest)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    for token in body.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        match lower.as_str() {
            "et" | "expandtab" => out.hard_tabs = Some(false),
            "noet" | "noexpandtab" => out.hard_tabs = Some(true),
            "wrap" => out.soft_wrap = Some(true),
            "nowrap" => out.soft_wrap = Some(false),
            _ => {
                if let Some((k, v)) = token.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    match key.as_str() {
                        "ts" | "tabstop" | "sw" | "shiftwidth" | "sts" | "softtabstop" => {
                            if let Some(n) = parse_strict_tab_size(val) {
                                out.tab_size = Some(n);
                            }
                        }
                        "ft" | "filetype" | "syntax" => {
                            if let Some(l) = sanitize_lang_token(val) {
                                out.language = Some(l);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn sanitize_lang_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    if !trimmed
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'#'))
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modeline_rejects_unicode_tags_leading_zero_tabs_and_flag_like_languages() {
        let tagged = parse_modeline(&["// vim: ts=4 et\u{E0001}"], &[]);
        assert_eq!(tagged, ModelineSettings::default());

        let padded_tab = parse_modeline(&["// vim: ts=0004 ft=--exec"], &[]);
        assert_eq!(padded_tab.tab_size, None);
        assert_eq!(padded_tab.language, None);

        let valid = parse_modeline(&["// vim: ts=4 ft=c++ et"], &[]);
        assert_eq!(valid.tab_size, Some(4));
        assert_eq!(valid.language.as_deref(), Some("c++"));
        assert_eq!(valid.hard_tabs, Some(false));
    }
}
