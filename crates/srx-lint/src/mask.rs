//! Markdown masker that keeps the exact byte length.

/// Masks Markdown syntax with ASCII spaces and keeps exact UTF-8 byte offsets.
///
/// Always keeps `masked.len() == content.len()` and leaves `\n` and `\r` in place.
pub fn mask_markdown_document(content: &str) -> String {
    let mut bytes = content.as_bytes().to_vec();
    let len = bytes.len();
    if len == 0 {
        return String::new();
    }

    let line_ranges = split_line_ranges(&bytes);
    let mut line_masked = vec![false; line_ranges.len()];

    // Pass 1: YAML (---) or TOML (+++) frontmatter at byte 0 (after optional UTF-8 BOM).
    let fm_start_line = if !line_ranges.is_empty() {
        let (s, e) = line_ranges[0];
        let first = strip_bom(strip_cr(&bytes[s..e]));
        if first == b"---" || first == b"+++" {
            let delim = first;
            let close_idx = (1..line_ranges.len()).find(|&idx| {
                let (ls, le) = line_ranges[idx];
                let line = strip_cr(&bytes[ls..le]);
                line == delim || (delim == b"---" && line == b"...")
            });
            if let Some(end_idx) = close_idx {
                for idx in 0..=end_idx {
                    mask_slice_keep_newlines(&mut bytes[line_ranges[idx].0..line_ranges[idx].1]);
                    line_masked[idx] = true;
                }
                end_idx + 1
            } else {
                // Unclosed opening horizontal rule: mask only line 0.
                mask_slice_keep_newlines(&mut bytes[s..e]);
                line_masked[0] = true;
                1
            }
        } else {
            0
        }
    } else {
        0
    };

    // Pass 2: CommonMark fenced code blocks (match fence char and length >= opening length).
    let mut active_fence: Option<(u8, usize)> = None;
    for idx in fm_start_line..line_ranges.len() {
        if line_masked[idx] {
            continue;
        }
        let (s, e) = line_ranges[idx];
        let line = strip_cr(&bytes[s..e]);
        if let Some((f_char, f_len)) = active_fence {
            let closes = is_closing_fence(line, f_char, f_len);
            mask_slice_keep_newlines(&mut bytes[s..e]);
            line_masked[idx] = true;
            if closes {
                active_fence = None;
            }
            continue;
        }
        if let Some((f_char, f_len)) = parse_opening_fence(line) {
            mask_slice_keep_newlines(&mut bytes[s..e]);
            line_masked[idx] = true;
            active_fence = Some((f_char, f_len));
        }
    }

    // Pass 3: Structural line checks (headings, HRs, tables, reference links, blockquotes).
    let mut idx = fm_start_line;
    while idx < line_ranges.len() {
        if line_masked[idx] {
            idx += 1;
            continue;
        }
        let (s, e) = line_ranges[idx];
        let line = strip_cr(&bytes[s..e]);
        let trimmed = trim_ascii_leading(line);

        if is_atx_heading(line)
            || is_horizontal_rule(trimmed)
            || is_reference_link_def(trimmed)
            || trimmed.starts_with(b"|")
        {
            mask_slice_keep_newlines(&mut bytes[s..e]);
            line_masked[idx] = true;
            idx += 1;
            continue;
        }

        // Headerless GFM pipe table: row followed by delimiter row (`| --- | --- |`).
        if idx + 1 < line_ranges.len() && !line_masked[idx + 1] && line.contains(&b'|') {
            let (ns, ne) = line_ranges[idx + 1];
            let next_line = strip_cr(&bytes[ns..ne]);
            if is_gfm_table_delimiter(next_line) {
                mask_slice_keep_newlines(&mut bytes[s..e]);
                line_masked[idx] = true;
                mask_slice_keep_newlines(&mut bytes[ns..ne]);
                line_masked[idx + 1] = true;
                idx += 2;
                while idx < line_ranges.len() && !line_masked[idx] {
                    let (bs, be) = line_ranges[idx];
                    let body = strip_cr(&bytes[bs..be]);
                    if body.contains(&b'|') && !trim_ascii_leading(body).is_empty() {
                        mask_slice_keep_newlines(&mut bytes[bs..be]);
                        line_masked[idx] = true;
                        idx += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
        }

        // Replace leading blockquote '>' markers with spaces so quoted prose stays checkable.
        let mut p = s;
        while p < e && (bytes[p] == b' ' || bytes[p] == b'\t' || bytes[p] == b'>') {
            if bytes[p] == b'>' {
                bytes[p] = b' ';
            }
            p += 1;
        }
        idx += 1;
    }

    // Pass 4: Single document-order pass for HTML comments and inline backtick code spans.
    mask_comments_and_inline_code_linear(&mut bytes);

    // Pass 5: Autolinks, inline link destinations, and bare URLs.
    mask_autolinks_linear(&mut bytes);
    mask_link_destinations_linear(&mut bytes);
    mask_bare_urls_linear(&mut bytes);

    // Every masked span uses ASCII delimiters only, so UTF-8 validity and byte length stay intact.
    debug_assert_eq!(bytes.len(), content.len());
    String::from_utf8(bytes).unwrap_or_else(|_| " ".repeat(content.len()))
}

fn split_line_ranges(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            ranges.push((start, i));
            start = i + 1;
        }
    }
    ranges.push((start, bytes.len()));
    ranges
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn strip_bom(line: &[u8]) -> &[u8] {
    line.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(line)
}

fn trim_ascii_leading(slice: &[u8]) -> &[u8] {
    let mut i = 0usize;
    while i < slice.len() && (slice[i] == b' ' || slice[i] == b'\t') {
        i += 1;
    }
    &slice[i..]
}

fn mask_slice_keep_newlines(slice: &mut [u8]) {
    for b in slice.iter_mut() {
        if *b != b'\n' && *b != b'\r' {
            *b = b' ';
        }
    }
}

fn parse_opening_fence(line: &[u8]) -> Option<(u8, usize)> {
    let mut spaces = 0usize;
    while spaces < line.len() && line[spaces] == b' ' {
        spaces += 1;
    }
    if spaces > 3 || spaces >= line.len() {
        return None;
    }
    let ch = line[spaces];
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let mut count = 0usize;
    while spaces + count < line.len() && line[spaces + count] == ch {
        count += 1;
    }
    if count < 3 {
        return None;
    }
    // CommonMark forbids backticks in the info string of a backtick fence.
    if ch == b'`' && line[spaces + count..].contains(&b'`') {
        return None;
    }
    Some((ch, count))
}

fn is_closing_fence(line: &[u8], f_char: u8, min_len: usize) -> bool {
    let mut spaces = 0usize;
    while spaces < line.len() && line[spaces] == b' ' {
        spaces += 1;
    }
    if spaces > 3 || spaces >= line.len() || line[spaces] != f_char {
        return false;
    }
    let mut count = 0usize;
    while spaces + count < line.len() && line[spaces + count] == f_char {
        count += 1;
    }
    if count < min_len {
        return false;
    }
    line[spaces + count..]
        .iter()
        .all(|&b| b == b' ' || b == b'\t')
}

fn is_atx_heading(line: &[u8]) -> bool {
    let mut spaces = 0usize;
    while spaces < line.len() && line[spaces] == b' ' {
        spaces += 1;
    }
    if spaces > 3 || spaces >= line.len() || line[spaces] != b'#' {
        return false;
    }
    let mut hashes = 0usize;
    while spaces + hashes < line.len() && line[spaces + hashes] == b'#' {
        hashes += 1;
    }
    if !(1..=6).contains(&hashes) {
        return false;
    }
    let after = spaces + hashes;
    after == line.len() || matches!(line[after], b' ' | b'\t')
}

fn is_horizontal_rule(trimmed: &[u8]) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    let marker = trimmed[0];
    if !matches!(marker, b'-' | b'*' | b'_') {
        return false;
    }
    let mut count = 0usize;
    for &b in trimmed {
        if b == marker {
            count += 1;
        } else if b != b' ' && b != b'\t' {
            return false;
        }
    }
    count >= 3
}

fn is_reference_link_def(trimmed: &[u8]) -> bool {
    let Some(after_open) = trimmed.strip_prefix(b"[") else {
        return false;
    };
    let Some(close_pos) = after_open.windows(2).position(|w| w == b"]:") else {
        return false;
    };
    if close_pos == 0 || after_open[..close_pos].contains(&b'[') {
        return false;
    }
    let rest = trim_ascii_leading(&after_open[close_pos + 2..]);
    if rest.is_empty() {
        return false;
    }
    let first_tok_end = rest
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(rest.len());
    let dest = &rest[..first_tok_end];
    let looks_like_dest = dest.starts_with(b"<")
        || dest.starts_with(b"http://")
        || dest.starts_with(b"https://")
        || dest.starts_with(b"mailto:")
        || dest.starts_with(b"/")
        || dest.starts_with(b"./")
        || dest.starts_with(b"../")
        || dest.starts_with(b"#");
    looks_like_dest || first_tok_end == rest.len()
}

fn is_gfm_table_delimiter(line: &[u8]) -> bool {
    let trimmed = trim_ascii_leading(line);
    if !trimmed.contains(&b'|') || !trimmed.contains(&b'-') {
        return false;
    }
    let mut has_dash = false;
    for &b in trimmed {
        match b {
            b'-' => has_dash = true,
            b'|' | b':' | b' ' | b'\t' => {}
            _ => return false,
        }
    }
    has_dash
}

/// Processes HTML comments and inline backtick spans in document order.
fn mask_comments_and_inline_code_linear(bytes: &mut [u8]) {
    use std::collections::BTreeMap;

    // Pre-index backtick runs by length per paragraph for O(N) amortized lookup.
    let mut para_end_for_pos = vec![0usize; bytes.len()];
    let mut p_start = 0usize;
    while p_start < bytes.len() {
        let mut p_end = p_start;
        while p_end < bytes.len() {
            if bytes[p_end] == b'\n' {
                let mut next = p_end + 1;
                if next < bytes.len() && bytes[next] == b'\r' {
                    next += 1;
                }
                if next < bytes.len() && bytes[next] == b'\n' {
                    break;
                }
            }
            p_end += 1;
        }
        for slot in &mut para_end_for_pos[p_start..p_end] {
            *slot = p_end;
        }
        if p_end < bytes.len() {
            para_end_for_pos[p_end] = p_end;
        }
        p_start = p_end.saturating_add(1);
    }

    let mut runs_by_para_len: BTreeMap<(usize, usize), Vec<(usize, usize)>> = BTreeMap::new();
    let mut scan = 0usize;
    while scan < bytes.len() {
        if bytes[scan] == b'`' {
            let start = scan;
            let p_end = para_end_for_pos[start];
            while scan < bytes.len() && bytes[scan] == b'`' {
                scan += 1;
            }
            let rlen = scan - start;
            runs_by_para_len
                .entry((p_end, rlen))
                .or_default()
                .push((start, scan));
        } else {
            scan += 1;
        }
    }
    let mut cursor_map: BTreeMap<(usize, usize), usize> = BTreeMap::new();

    let mut i = 0usize;
    let mut in_comment = false;
    while i < bytes.len() {
        if in_comment {
            if i + 2 < bytes.len() && &bytes[i..i + 3] == b"-->" {
                bytes[i] = b' ';
                bytes[i + 1] = b' ';
                bytes[i + 2] = b' ';
                i += 3;
                in_comment = false;
            } else {
                if bytes[i] != b'\n' && bytes[i] != b'\r' {
                    bytes[i] = b' ';
                }
                i += 1;
            }
            continue;
        }

        if i + 3 < bytes.len() && &bytes[i..i + 4] == b"<!--" {
            bytes[i] = b' ';
            bytes[i + 1] = b' ';
            bytes[i + 2] = b' ';
            bytes[i + 3] = b' ';
            i += 4;
            in_comment = true;
            continue;
        }

        if bytes[i] == b'`' {
            let mut backslashes = 0usize;
            let mut k = i;
            while k > 0 && bytes[k - 1] == b'\\' {
                backslashes += 1;
                k -= 1;
            }
            if backslashes % 2 == 1 {
                i += 1;
                continue;
            }
            let open_start = i;
            let p_end = para_end_for_pos[open_start];
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let rlen = i - open_start;
            let key = (p_end, rlen);
            if let Some(list) = runs_by_para_len.get(&key) {
                let cur = cursor_map.entry(key).or_insert(0);
                while *cur < list.len() && list[*cur].0 <= open_start {
                    *cur += 1;
                }
                if let Some(&(_, close_end)) = list.get(*cur) {
                    mask_slice_keep_newlines(&mut bytes[open_start..close_end]);
                    *cur += 1;
                    i = close_end;
                }
            }
            continue;
        }

        i += 1;
    }
}

fn mask_autolinks_linear(bytes: &mut [u8]) {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some(rel_end) = bytes[i + 1..]
                .iter()
                .position(|&b| b == b'>' || b == b'\n' || b == b'\r' || b == b' ' || b == b'<')
            && bytes[i + 1 + rel_end] == b'>'
        {
            let inner = &bytes[i + 1..i + 1 + rel_end];
            if inner.starts_with(b"http://")
                || inner.starts_with(b"https://")
                || inner.starts_with(b"mailto:")
                || (inner.contains(&b'@') && inner.contains(&b'.'))
            {
                mask_slice_keep_newlines(&mut bytes[i..=i + 1 + rel_end]);
                i = i + 2 + rel_end;
                continue;
            }
        }
        i += 1;
    }
}

/// Stack and difference-array masker for link destinations with balanced parentheses.
fn mask_link_destinations_linear(bytes: &mut [u8]) {
    let n = bytes.len();
    let mut diff = vec![0i32; n + 1];
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();

    let mut escaped = false;
    for i in 0..n {
        if escaped {
            escaped = false;
            if bytes[i] == b'\n' {
                stack.clear();
            }
            continue;
        }
        if bytes[i] == b'\\' && !stack.is_empty() {
            escaped = true;
            continue;
        }
        match bytes[i] {
            b'(' => {
                let is_link = i > 0 && bytes[i - 1] == b']';
                stack.push((i, is_link));
            }
            b')' => {
                if let Some((open_idx, is_link)) = stack.pop()
                    && is_link
                {
                    diff[open_idx] += 1;
                    diff[i + 1] -= 1;
                    spans.push((open_idx, i));
                }
            }
            b'\n' => {
                stack.clear();
            }
            _ => {}
        }
    }

    let mut cover = 0i32;
    for i in 0..n {
        cover += diff[i];
        if cover > 0 && bytes[i] != b'\n' && bytes[i] != b'\r' {
            bytes[i] = b' ';
        }
    }

    // Mask link label text if the label itself is a raw URL (`[https://example.com](...)`).
    // Stop at ']' as well as '[' and '\n' so repeated `]()` spans stay strictly O(N).
    for (open_paren, _close_paren) in spans {
        if open_paren >= 2 && bytes[open_paren - 1] == b']' {
            let mut k = open_paren - 1;
            while k > 0 && bytes[k - 1] != b'[' && bytes[k - 1] != b']' && bytes[k - 1] != b'\n' {
                k -= 1;
            }
            if k > 0 && bytes[k - 1] == b'[' {
                let label = &bytes[k..open_paren - 1];
                if label.starts_with(b"http://") || label.starts_with(b"https://") {
                    mask_slice_keep_newlines(&mut bytes[k..open_paren - 1]);
                }
            }
        }
    }
}

fn mask_bare_urls_linear(bytes: &mut [u8]) {
    let mut i = 0usize;
    while i < bytes.len() {
        let is_url = bytes[i..].starts_with(b"https://") || bytes[i..].starts_with(b"http://");
        if is_url {
            let start = i;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'"' | b'\'' | b')' | b']'
                )
            {
                i += 1;
            }
            let mut end = i;
            while end > start && matches!(bytes[end - 1], b'.' | b'!' | b'?' | b',' | b';' | b':') {
                end -= 1;
            }
            mask_slice_keep_newlines(&mut bytes[start..end]);
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_mask_issue_hashtags_as_atx_headings() {
        let doc = "#123 utilize this\n## Real Heading\n";
        let masked = mask_markdown_document(doc);
        assert_eq!(masked.len(), doc.len());
        assert!(masked.contains("utilize this"));
        assert!(!masked.contains("Real Heading"));
    }

    #[test]
    fn escaped_opening_backtick_does_not_steal_following_code_span() {
        let doc = r"Use \` literal then `hidden` and utilize.";
        let masked = mask_markdown_document(doc);
        assert_eq!(masked.len(), doc.len());
        assert!(masked.contains("literal then"));
        assert!(!masked.contains("hidden"));
        assert!(masked.contains("utilize."));

        // Backslash inside code span stays literal so closing backtick still terminates it.
        let inner = r"Use `a\` then utilize.";
        let masked_inner = mask_markdown_document(inner);
        assert_eq!(masked_inner.len(), inner.len());
        assert!(!masked_inner.contains("a\\"));
        assert!(masked_inner.contains("utilize."));
    }

    #[test]
    fn link_destination_masker_ignores_escaped_closing_paren() {
        let doc = r"See [Rust](https://example.org/rust_\)utilize) now.";
        let masked = mask_markdown_document(doc);
        assert_eq!(masked.len(), doc.len());
        assert!(!masked.contains("utilize"));
        assert!(masked.contains("now."));
    }
}
