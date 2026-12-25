// Portions adapted from RSCode (https://github.com/rokartur/rscode, Apache-2.0): diff algorithms.
// See NOTICE for upstream attribution.
//! Provides a line and word diff engine in pure Rust. Deduplicates moved blocks and
//! re-anchors `HashAnchoredAnnotation` (`design/roadmap.md` §3.2, `FF-041`).

use crate::buffer::TextBuffer;
use serde::{Deserialize, Serialize};
use srx_proto::{ByteOffset, Oid, TrustRank};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

/// Default maximum line length in bytes for inline word diff.
pub const DEFAULT_WORD_DIFF_MAX_LINE_BYTES: usize = 4_096;

/// Default limit on DP table cells for word diff.
pub const DEFAULT_WORD_DIFF_MAX_CELLS: usize = 65_536;

/// Default limit on DP table cells for line diff.
const LINE_DIFF_MAX_CELLS: usize = 250_000;

/// Maximum total bytes to hash during annotation anchor search.
const MAX_REANCHOR_HASH_BYTES: usize = 16 * 1024 * 1024;

/// Line or word edit operation inside a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiffOp {
    Equal,
    Delete,
    Insert,
}

/// One line inside a computed diff report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub op: DiffOp,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub text: String,
}

/// Contiguous changed hunk with `1`-based line ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub lines: Vec<DiffLine>,
}

/// Detected block of lines moved without content edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedLineBlock {
    pub old_start: u32,
    pub new_start: u32,
    pub line_count: u32,
}

/// Output from a line-sequence diff.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiffReport {
    pub hunks: Vec<DiffHunk>,
    pub moved_blocks: Vec<MovedLineBlock>,
    pub added_lines: u32,
    pub deleted_lines: u32,
}

/// Word-diff segment with **line-relative** UTF-8 `ByteOffset` ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordDiffSegment {
    pub op: DiffOp,
    pub old_range: Option<Range<ByteOffset>>,
    pub new_range: Option<Range<ByteOffset>>,
    pub text: String,
}

/// Computes a line diff in pure Rust. Trims shared prefix and suffix lines and detects moved blocks.
///
/// Clean-room implementation adapted from the RSCode diff design (`Apache-2.0`).
pub fn compute_line_diff(old: &str, new: &str) -> DiffReport {
    let old_lines: Vec<&str> = split_lines_no_trailing_empty(old);
    let new_lines: Vec<&str> = split_lines_no_trailing_empty(new);

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }

    if prefix == old_end && prefix == new_end {
        return DiffReport::default();
    }

    let old_mid = &old_lines[prefix..old_end];
    let new_mid = &new_lines[prefix..new_end];
    let ops = lcs_diff_ops(old_mid, new_mid, LINE_DIFF_MAX_CELLS);

    let mut hunks = Vec::new();
    let mut added_lines = 0u32;
    let mut deleted_lines = 0u32;
    let mut deleted_map: HashMap<&str, Vec<u32>> = HashMap::new();
    let mut inserted_list: Vec<(u32, &str)> = Vec::new();

    let mut old_idx = prefix;
    let mut new_idx = prefix;
    let mut cur_lines: Vec<DiffLine> = Vec::new();
    let mut cur_old_start = u32::try_from(old_idx.saturating_add(1)).unwrap_or(u32::MAX);
    let mut cur_new_start = u32::try_from(new_idx.saturating_add(1)).unwrap_or(u32::MAX);
    let mut cur_old_count = 0u32;
    let mut cur_new_count = 0u32;

    for op in ops {
        match op {
            DiffOp::Equal => {
                if !cur_lines.is_empty() {
                    hunks.push(DiffHunk {
                        old_start: cur_old_start,
                        old_count: cur_old_count,
                        new_start: cur_new_start,
                        new_count: cur_new_count,
                        lines: std::mem::take(&mut cur_lines),
                    });
                    cur_old_count = 0;
                    cur_new_count = 0;
                }
                old_idx += 1;
                new_idx += 1;
            }
            DiffOp::Delete => {
                if cur_lines.is_empty() {
                    cur_old_start = u32::try_from(old_idx.saturating_add(1)).unwrap_or(u32::MAX);
                    cur_new_start = u32::try_from(new_idx.saturating_add(1)).unwrap_or(u32::MAX);
                }
                let text = old_lines[old_idx];
                let line_no = u32::try_from(old_idx.saturating_add(1)).unwrap_or(u32::MAX);
                deleted_map.entry(text).or_default().push(line_no);
                cur_lines.push(DiffLine {
                    op: DiffOp::Delete,
                    old_line: Some(line_no),
                    new_line: None,
                    text: text.to_owned(),
                });
                old_idx += 1;
                cur_old_count = cur_old_count.saturating_add(1);
                deleted_lines = deleted_lines.saturating_add(1);
            }
            DiffOp::Insert => {
                if cur_lines.is_empty() {
                    cur_old_start = u32::try_from(old_idx.saturating_add(1)).unwrap_or(u32::MAX);
                    cur_new_start = u32::try_from(new_idx.saturating_add(1)).unwrap_or(u32::MAX);
                }
                let text = new_lines[new_idx];
                let line_no = u32::try_from(new_idx.saturating_add(1)).unwrap_or(u32::MAX);
                inserted_list.push((line_no, text));
                cur_lines.push(DiffLine {
                    op: DiffOp::Insert,
                    old_line: None,
                    new_line: Some(line_no),
                    text: text.to_owned(),
                });
                new_idx += 1;
                cur_new_count = cur_new_count.saturating_add(1);
                added_lines = added_lines.saturating_add(1);
            }
        }
    }

    if !cur_lines.is_empty() {
        hunks.push(DiffHunk {
            old_start: cur_old_start,
            old_count: cur_old_count,
            new_start: cur_new_start,
            new_count: cur_new_count,
            lines: cur_lines,
        });
    }

    let moved_blocks = detect_moved_blocks(&deleted_map, &inserted_list);

    DiffReport {
        hunks,
        moved_blocks,
        added_lines,
        deleted_lines,
    }
}

/// Computes a line diff across two [`TextBuffer`] snapshots.
pub fn compute_buffer_diff(
    old: &dyn TextBuffer,
    new: &dyn TextBuffer,
) -> Result<DiffReport, crate::buffer::BufferError> {
    let old_text = old.slice_utf8(ByteOffset(0)..old.len_bytes())?;
    let new_text = new.slice_utf8(ByteOffset(0)..new.len_bytes())?;
    Ok(compute_line_diff(&old_text, &new_text))
}

/// Computes an inline word diff with default byte and DP-cell caps.
pub fn compute_word_diff(old_line: &str, new_line: &str) -> Vec<WordDiffSegment> {
    compute_word_diff_bounded(
        old_line,
        new_line,
        DEFAULT_WORD_DIFF_MAX_LINE_BYTES,
        DEFAULT_WORD_DIFF_MAX_CELLS,
    )
}

/// Computes a bounded inline word diff over UAX #29 word boundaries.
///
/// `old_range` and `new_range` are line-relative UTF-8 `ByteOffset` ranges.
/// Join `Equal` and `Delete` segments to build `old_line`. Join `Equal` and `Insert` segments to build `new_line`.
pub fn compute_word_diff_bounded(
    old_line: &str,
    new_line: &str,
    max_line_bytes: usize,
    max_dp_cells: usize,
) -> Vec<WordDiffSegment> {
    if old_line.is_empty() && new_line.is_empty() {
        return Vec::new();
    }
    if old_line == new_line {
        return vec![WordDiffSegment {
            op: DiffOp::Equal,
            old_range: Some(ByteOffset(0)..ByteOffset(old_line.len() as u64)),
            new_range: Some(ByteOffset(0)..ByteOffset(new_line.len() as u64)),
            text: old_line.to_owned(),
        }];
    }

    // Fast path for oversized lines: trim byte-level prefix and suffix with zero token allocation.
    if old_line.len() > max_line_bytes || new_line.len() > max_line_bytes {
        let old_b = old_line.as_bytes();
        let new_b = new_line.as_bytes();
        let min_len = old_b.len().min(new_b.len());
        let mut pref = 0usize;
        while pref < min_len && old_b[pref] == new_b[pref] {
            pref += 1;
        }
        while pref > 0 && (!old_line.is_char_boundary(pref) || !new_line.is_char_boundary(pref)) {
            pref -= 1;
        }
        let max_suf = min_len - pref;
        let mut suf = 0usize;
        while suf < max_suf && old_b[old_b.len() - 1 - suf] == new_b[new_b.len() - 1 - suf] {
            suf += 1;
        }
        while suf > 0
            && (!old_line.is_char_boundary(old_b.len() - suf)
                || !new_line.is_char_boundary(new_b.len() - suf))
        {
            suf -= 1;
        }
        let mut out = Vec::new();
        if pref > 0 {
            push_word_seg(
                &mut out,
                DiffOp::Equal,
                Some(0..pref),
                Some(0..pref),
                &old_line[..pref],
            );
        }
        let old_mid_end = old_b.len() - suf;
        let new_mid_end = new_b.len() - suf;
        if pref < old_mid_end {
            push_word_seg(
                &mut out,
                DiffOp::Delete,
                Some(pref..old_mid_end),
                None,
                &old_line[pref..old_mid_end],
            );
        }
        if pref < new_mid_end {
            push_word_seg(
                &mut out,
                DiffOp::Insert,
                None,
                Some(pref..new_mid_end),
                &new_line[pref..new_mid_end],
            );
        }
        if suf > 0 {
            push_word_seg(
                &mut out,
                DiffOp::Equal,
                Some(old_mid_end..old_b.len()),
                Some(new_mid_end..new_b.len()),
                &old_line[old_mid_end..],
            );
        }
        return out;
    }

    let old_toks: Vec<(usize, &str)> = old_line.split_word_bound_indices().collect();
    let new_toks: Vec<(usize, &str)> = new_line.split_word_bound_indices().collect();

    let mut prefix = 0usize;
    while prefix < old_toks.len()
        && prefix < new_toks.len()
        && old_toks[prefix].1 == new_toks[prefix].1
    {
        prefix += 1;
    }

    let mut old_end = old_toks.len();
    let mut new_end = new_toks.len();
    while old_end > prefix && new_end > prefix && old_toks[old_end - 1].1 == new_toks[new_end - 1].1
    {
        old_end -= 1;
        new_end -= 1;
    }

    let mut out: Vec<WordDiffSegment> = Vec::new();

    if prefix > 0 {
        let end_b = old_toks[prefix - 1].0 + old_toks[prefix - 1].1.len();
        push_word_seg(
            &mut out,
            DiffOp::Equal,
            Some(0..end_b),
            Some(0..end_b),
            &old_line[..end_b],
        );
    }

    let old_words: Vec<&str> = old_toks[prefix..old_end].iter().map(|&(_, s)| s).collect();
    let new_words: Vec<&str> = new_toks[prefix..new_end].iter().map(|&(_, s)| s).collect();
    let ops = lcs_diff_ops(&old_words, &new_words, max_dp_cells);

    let mut oi = prefix;
    let mut ni = prefix;
    for op in ops {
        match op {
            DiffOp::Equal => {
                let (os, ot) = old_toks[oi];
                let (ns, nt) = new_toks[ni];
                push_word_seg(
                    &mut out,
                    DiffOp::Equal,
                    Some(os..os + ot.len()),
                    Some(ns..ns + nt.len()),
                    ot,
                );
                oi += 1;
                ni += 1;
            }
            DiffOp::Delete => {
                let (os, ot) = old_toks[oi];
                push_word_seg(&mut out, DiffOp::Delete, Some(os..os + ot.len()), None, ot);
                oi += 1;
            }
            DiffOp::Insert => {
                let (ns, nt) = new_toks[ni];
                push_word_seg(&mut out, DiffOp::Insert, None, Some(ns..ns + nt.len()), nt);
                ni += 1;
            }
        }
    }

    if old_end < old_toks.len() {
        let os = old_toks[old_end].0;
        let ns = new_toks[new_end].0;
        push_word_seg(
            &mut out,
            DiffOp::Equal,
            Some(os..old_line.len()),
            Some(ns..new_line.len()),
            &old_line[os..],
        );
    }

    out
}

fn push_word_seg(
    out: &mut Vec<WordDiffSegment>,
    op: DiffOp,
    old_range: Option<Range<usize>>,
    new_range: Option<Range<usize>>,
    text: &str,
) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.op == op
    {
        if let (Some(lr), Some(nr)) = (last.old_range.as_mut(), old_range.as_ref()) {
            lr.end = ByteOffset(nr.end as u64);
        }
        if let (Some(lr), Some(nr)) = (last.new_range.as_mut(), new_range.as_ref()) {
            lr.end = ByteOffset(nr.end as u64);
        }
        last.text.push_str(text);
        return;
    }
    out.push(WordDiffSegment {
        op,
        old_range: old_range.map(|r| ByteOffset(r.start as u64)..ByteOffset(r.end as u64)),
        new_range: new_range.map(|r| ByteOffset(r.start as u64)..ByteOffset(r.end as u64)),
        text: text.to_owned(),
    });
}

fn split_lines_no_trailing_empty(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    body.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

fn lcs_diff_ops<T: Eq>(old: &[T], new: &[T], max_dp_cells: usize) -> Vec<DiffOp> {
    let n = old.len();
    let m = new.len();
    if n == 0 {
        return vec![DiffOp::Insert; m];
    }
    if m == 0 {
        return vec![DiffOp::Delete; n];
    }
    let Some(cells) = n
        .checked_add(1)
        .and_then(|r| r.checked_mul(m.checked_add(1)?))
    else {
        let mut out = Vec::with_capacity(n.saturating_add(m));
        out.extend(std::iter::repeat_n(DiffOp::Delete, n));
        out.extend(std::iter::repeat_n(DiffOp::Insert, m));
        return out;
    };
    if cells > max_dp_cells {
        let mut out = Vec::with_capacity(n.saturating_add(m));
        out.extend(std::iter::repeat_n(DiffOp::Delete, n));
        out.extend(std::iter::repeat_n(DiffOp::Insert, m));
        return out;
    }

    let cols = m + 1;
    let mut dp = vec![0u32; cells];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let val = if old[i] == new[j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
            dp[i * cols + j] = val;
        }
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old[i] == new[j] {
            ops.push(DiffOp::Equal);
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            ops.push(DiffOp::Delete);
            i += 1;
        } else {
            ops.push(DiffOp::Insert);
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Delete);
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Insert);
        j += 1;
    }
    ops
}

fn detect_moved_blocks(
    deleted_map: &HashMap<&str, Vec<u32>>,
    inserted_list: &[(u32, &str)],
) -> Vec<MovedLineBlock> {
    let mut blocks = Vec::new();
    let mut used_old_lines: HashSet<u32> = HashSet::new();
    let mut i = 0usize;
    while i < inserted_list.len() {
        let (new_start, text) = inserted_list[i];
        let Some(old_candidates) = deleted_map.get(text) else {
            i += 1;
            continue;
        };
        if old_candidates.len() > 64 {
            i += 1;
            continue;
        }
        let mut best_old = 0u32;
        let mut best_len = 0u32;
        for &old_start in old_candidates {
            if used_old_lines.contains(&old_start) {
                continue;
            }
            let mut len = 1u32;
            while i.saturating_add(len as usize) < inserted_list.len() {
                let Some(target_new) = new_start.checked_add(len) else {
                    break;
                };
                let Some(target_old) = old_start.checked_add(len) else {
                    break;
                };
                let (next_new, next_text) = inserted_list[i + (len as usize)];
                if next_new != target_new || used_old_lines.contains(&target_old) {
                    break;
                }
                let matches_old = deleted_map
                    .get(next_text)
                    .is_some_and(|olds| olds.binary_search(&target_old).is_ok());
                if !matches_old {
                    break;
                }
                len = len.saturating_add(1);
            }
            if len > best_len || (len == best_len && len > 0 && old_start < best_old) {
                best_len = len;
                best_old = old_start;
            }
        }
        if best_len >= 2 {
            for offset in 0..best_len {
                if let Some(line_no) = best_old.checked_add(offset) {
                    used_old_lines.insert(line_no);
                }
            }
            blocks.push(MovedLineBlock {
                old_start: best_old,
                new_start,
                line_count: best_len,
            });
            i += best_len as usize;
        } else {
            i += 1;
        }
    }
    blocks
}

/// Inline review comment anchored to a BLAKE3 line-slice prefix (`specs/README.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashAnchoredAnnotation {
    pub annotation_id: [u8; 16],
    pub file_path: String,
    pub base_oid: Oid,
    pub line_start: u32,
    pub line_end: u32,
    pub line_blake3_prefix: [u8; 8],
    pub trust_rank: TrustRank,
    pub body: String,
}

/// Status returned after an attempt to anchor a [`HashAnchoredAnnotation`] in updated buffer text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnotationAnchorStatus {
    Exact,
    Relocated { new_start: u32, new_end: u32 },
    Orphaned,
}

/// Computes the canonical 8-byte BLAKE3 prefix over a normalized slice of lines.
pub fn compute_line_blake3_prefix(slice: &str) -> [u8; 8] {
    let digest = blake3::hash(slice.as_bytes());
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    prefix
}

fn hash_line_window(lines: &[&str], budget: &mut usize) -> Option<[u8; 8]> {
    let mut hasher = blake3::Hasher::new();
    for (idx, line) in lines.iter().enumerate() {
        let step = line.len().saturating_add(usize::from(idx > 0));
        if step > *budget {
            return None;
        }
        *budget -= step;
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(line.as_bytes());
    }
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    Some(prefix)
}

/// Re-anchors an annotation against `new_text` (`1`-based inclusive line numbers).
///
/// Computes BLAKE3 hashes incrementally and searches outward from the original anchor.
/// Limits total hashed bytes to prevent CPU exhaustion.
pub fn reanchor_annotation(
    annotation: &HashAnchoredAnnotation,
    new_text: &str,
) -> AnnotationAnchorStatus {
    if annotation.line_start == 0 || annotation.line_end < annotation.line_start {
        return AnnotationAnchorStatus::Orphaned;
    }
    let lines = split_lines_no_trailing_empty(new_text);
    let span_len_u64 = u64::from(annotation.line_end) - u64::from(annotation.line_start) + 1;
    let Ok(span_len) = usize::try_from(span_len_u64) else {
        return AnnotationAnchorStatus::Orphaned;
    };
    if span_len > lines.len() {
        return AnnotationAnchorStatus::Orphaned;
    }

    let max_start = lines.len() - span_len;
    let exact_start = (annotation.line_start - 1) as usize;
    let mut budget = MAX_REANCHOR_HASH_BYTES;

    if exact_start <= max_start {
        let Some(prefix) =
            hash_line_window(&lines[exact_start..exact_start + span_len], &mut budget)
        else {
            return AnnotationAnchorStatus::Orphaned;
        };
        if prefix == annotation.line_blake3_prefix {
            return AnnotationAnchorStatus::Exact;
        }
    } else {
        // File shrunk past exact_start; check max_start before walking outward.
        let Some(prefix) = hash_line_window(&lines[max_start..max_start + span_len], &mut budget)
        else {
            return AnnotationAnchorStatus::Orphaned;
        };
        if prefix == annotation.line_blake3_prefix {
            return relocated_status(max_start, span_len);
        }
    }

    let center = exact_start.min(max_start);
    let max_dist = center.max(max_start.saturating_sub(center));
    for dist in 1..=max_dist {
        if let Some(cand) = center.checked_sub(dist)
            && cand != exact_start
        {
            let Some(prefix) = hash_line_window(&lines[cand..cand + span_len], &mut budget) else {
                return AnnotationAnchorStatus::Orphaned;
            };
            if prefix == annotation.line_blake3_prefix {
                return relocated_status(cand, span_len);
            }
        }
        if let Some(cand) = center.checked_add(dist)
            && cand <= max_start
            && cand != exact_start
        {
            let Some(prefix) = hash_line_window(&lines[cand..cand + span_len], &mut budget) else {
                return AnnotationAnchorStatus::Orphaned;
            };
            if prefix == annotation.line_blake3_prefix {
                return relocated_status(cand, span_len);
            }
        }
    }

    AnnotationAnchorStatus::Orphaned
}

fn relocated_status(start_idx: usize, span_len: usize) -> AnnotationAnchorStatus {
    let Ok(new_start) = u32::try_from(start_idx.saturating_add(1)) else {
        return AnnotationAnchorStatus::Orphaned;
    };
    let Ok(new_end) = u32::try_from(start_idx.saturating_add(span_len)) else {
        return AnnotationAnchorStatus::Orphaned;
    };
    AnnotationAnchorStatus::Relocated { new_start, new_end }
}

/// Resolution choice for a single 3-way merge conflict (`FF-046`, `FF-151`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MergeResolution {
    #[default]
    Unresolved,
    Ours,
    Theirs,
    BothOursFirst,
    BothTheirsFirst,
    Base,
    Custom(String),
}

/// Clean or conflicted region inside a [`ThreeWayMergeDoc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeRegion {
    Clean {
        lines: Vec<String>,
    },
    Conflict {
        id: u32,
        base: Vec<String>,
        ours: Vec<String>,
        theirs: Vec<String>,
        resolution: MergeResolution,
    },
}

/// Interactive 3-way merge document computed from `(base, ours, theirs)`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ThreeWayMergeDoc {
    pub regions: Vec<MergeRegion>,
}

#[derive(Debug, Clone)]
struct BaseEdit {
    old_start: usize,
    old_end: usize,
    replacement: Vec<String>,
}

fn hunks_to_base_edits(report: &DiffReport) -> Vec<BaseEdit> {
    report
        .hunks
        .iter()
        .map(|h| {
            let old_start = usize::try_from(h.old_start.saturating_sub(1)).unwrap_or(0);
            let old_count = usize::try_from(h.old_count).unwrap_or(0);
            let old_end = old_start.saturating_add(old_count);
            let replacement = h
                .lines
                .iter()
                .filter(|l| l.op == DiffOp::Insert)
                .map(|l| l.text.clone())
                .collect();
            BaseEdit {
                old_start,
                old_end,
                replacement,
            }
        })
        .collect()
}

fn apply_base_edits(
    base_lines: &[&str],
    cluster_start: usize,
    cluster_end: usize,
    edits: &[&BaseEdit],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = cluster_start;
    for edit in edits {
        let s = edit.old_start.clamp(cluster_start, cluster_end);
        let e = edit.old_end.clamp(s, cluster_end);
        if pos < s {
            out.extend(base_lines[pos..s].iter().map(|&l| l.to_owned()));
        }
        out.extend(edit.replacement.iter().cloned());
        pos = e;
    }
    if pos < cluster_end {
        out.extend(base_lines[pos..cluster_end].iter().map(|&l| l.to_owned()));
    }
    out
}

fn push_clean_region(regions: &mut Vec<MergeRegion>, lines: Vec<String>) {
    if lines.is_empty() {
        return;
    }
    if let Some(MergeRegion::Clean { lines: prev }) = regions.last_mut() {
        prev.extend(lines);
    } else {
        regions.push(MergeRegion::Clean { lines });
    }
}

/// Computes a 3-way merge across `base`, `ours`, and `theirs`.
///
/// Auto-merges disjoint edits and identical concurrent edits.
/// Emits [`MergeRegion::Conflict`] for overlapping divergent edits.
pub fn compute_three_way_merge(base: &str, ours: &str, theirs: &str) -> ThreeWayMergeDoc {
    let base_lines = split_lines_no_trailing_empty(base);
    let our_edits = hunks_to_base_edits(&compute_line_diff(base, ours));
    let their_edits = hunks_to_base_edits(&compute_line_diff(base, theirs));

    let mut regions = Vec::new();
    let mut base_pos = 0usize;
    let mut oi = 0usize;
    let mut ti = 0usize;
    let mut next_conflict_id = 1u32;

    while oi < our_edits.len() || ti < their_edits.len() {
        let next_start = match (our_edits.get(oi), their_edits.get(ti)) {
            (Some(o), Some(t)) => o.old_start.min(t.old_start),
            (Some(o), None) => o.old_start,
            (None, Some(t)) => t.old_start,
            (None, None) => break,
        };
        let clamped_start = next_start.min(base_lines.len());
        if base_pos < clamped_start {
            push_clean_region(
                &mut regions,
                base_lines[base_pos..clamped_start]
                    .iter()
                    .map(|&l| l.to_owned())
                    .collect(),
            );
        }

        let cluster_start = clamped_start;
        let mut cluster_end = clamped_start;
        let mut c_ours: Vec<&BaseEdit> = Vec::new();
        let mut c_theirs: Vec<&BaseEdit> = Vec::new();

        // Seed cluster with all edits starting at cluster_start.
        while let Some(o) = our_edits.get(oi)
            && o.old_start == cluster_start
        {
            cluster_end = cluster_end.max(o.old_end);
            c_ours.push(o);
            oi += 1;
        }
        while let Some(t) = their_edits.get(ti)
            && t.old_start == cluster_start
        {
            cluster_end = cluster_end.max(t.old_end);
            c_theirs.push(t);
            ti += 1;
        }

        // Expand cluster while subsequent edits overlap or touch the active span.
        loop {
            let mut grew = false;
            if let Some(o) = our_edits.get(oi)
                && o.old_start < cluster_end
            {
                cluster_end = cluster_end.max(o.old_end);
                c_ours.push(o);
                oi += 1;
                grew = true;
            }
            if let Some(t) = their_edits.get(ti)
                && t.old_start < cluster_end
            {
                cluster_end = cluster_end.max(t.old_end);
                c_theirs.push(t);
                ti += 1;
                grew = true;
            }
            if !grew {
                break;
            }
        }

        let bounded_end = cluster_end.min(base_lines.len());
        let ours_slice = apply_base_edits(&base_lines, cluster_start, bounded_end, &c_ours);
        let theirs_slice = apply_base_edits(&base_lines, cluster_start, bounded_end, &c_theirs);

        if c_ours.is_empty() {
            push_clean_region(&mut regions, theirs_slice);
        } else if c_theirs.is_empty() || ours_slice == theirs_slice {
            push_clean_region(&mut regions, ours_slice);
        } else {
            let base_slice = base_lines[cluster_start..bounded_end]
                .iter()
                .map(|&l| l.to_owned())
                .collect();
            let id = next_conflict_id;
            next_conflict_id = next_conflict_id.saturating_add(1);
            regions.push(MergeRegion::Conflict {
                id,
                base: base_slice,
                ours: ours_slice,
                theirs: theirs_slice,
                resolution: MergeResolution::Unresolved,
            });
        }
        base_pos = bounded_end;
    }

    if base_pos < base_lines.len() {
        push_clean_region(
            &mut regions,
            base_lines[base_pos..]
                .iter()
                .map(|&l| l.to_owned())
                .collect(),
        );
    }

    ThreeWayMergeDoc { regions }
}

impl ThreeWayMergeDoc {
    /// Returns the total number of conflict regions (resolved and unresolved).
    pub fn conflict_count(&self) -> usize {
        self.regions
            .iter()
            .filter(|r| matches!(r, MergeRegion::Conflict { .. }))
            .count()
    }

    /// Returns the number of conflicts still marked [`MergeResolution::Unresolved`].
    pub fn unresolved_count(&self) -> usize {
        self.regions
            .iter()
            .filter(|r| {
                matches!(
                    r,
                    MergeRegion::Conflict {
                        resolution: MergeResolution::Unresolved,
                        ..
                    }
                )
            })
            .count()
    }

    /// Sets the resolution for conflict `id`. Returns `true` when found.
    pub fn resolve_conflict(&mut self, id: u32, resolution: MergeResolution) -> bool {
        for region in &mut self.regions {
            if let MergeRegion::Conflict {
                id: cur_id,
                resolution: cur_res,
                ..
            } = region
                && *cur_id == id
            {
                *cur_res = resolution;
                return true;
            }
        }
        false
    }

    /// Materializes merged text using diff3 markers for unresolved conflicts.
    pub fn materialize(&self, ours_label: &str, theirs_label: &str) -> String {
        let safe_ours = sanitize_conflict_label(ours_label, "ours");
        let safe_theirs = sanitize_conflict_label(theirs_label, "theirs");
        let mut out = String::new();
        for region in &self.regions {
            match region {
                MergeRegion::Clean { lines } => push_lines(&mut out, lines),
                MergeRegion::Conflict {
                    base,
                    ours,
                    theirs,
                    resolution,
                    ..
                } => match resolution {
                    MergeResolution::Unresolved => {
                        out.push_str("<<<<<<< ");
                        out.push_str(&safe_ours);
                        out.push('\n');
                        push_lines(&mut out, ours);
                        out.push_str("||||||| base\n");
                        push_lines(&mut out, base);
                        out.push_str("=======\n");
                        push_lines(&mut out, theirs);
                        out.push_str(">>>>>>> ");
                        out.push_str(&safe_theirs);
                        out.push('\n');
                    }
                    MergeResolution::Ours => push_lines(&mut out, ours),
                    MergeResolution::Theirs => push_lines(&mut out, theirs),
                    MergeResolution::BothOursFirst => {
                        push_lines(&mut out, ours);
                        push_lines(&mut out, theirs);
                    }
                    MergeResolution::BothTheirsFirst => {
                        push_lines(&mut out, theirs);
                        push_lines(&mut out, ours);
                    }
                    MergeResolution::Base => push_lines(&mut out, base),
                    MergeResolution::Custom(text) => {
                        out.push_str(text);
                        if !text.is_empty() && !text.ends_with('\n') {
                            out.push('\n');
                        }
                    }
                },
            }
        }
        out
    }
}

fn push_lines(out: &mut String, lines: &[String]) {
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
}

const MAX_CONFLICT_LABEL_BYTES: usize = 256;

fn is_invisible_or_bidi_label_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_conflict_label(raw: &str, fallback: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len().min(MAX_CONFLICT_LABEL_BYTES));
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            i += 1;
            if i < chars.len() && chars[i] == '[' {
                i += 1;
                while i < chars.len() {
                    let b = chars[i];
                    i += 1;
                    if ('@'..='~').contains(&b) {
                        break;
                    }
                }
            } else if i < chars.len() && chars[i] == ']' {
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\x07' {
                        i += 1;
                        break;
                    }
                    if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < chars.len() {
                i += 1;
            }
            continue;
        }
        if ch.is_control() || is_invisible_or_bidi_label_char(ch) {
            i += 1;
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_CONFLICT_LABEL_BYTES {
            break;
        }
        out.push(ch);
        i += 1;
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod diff_label_hardening_tests {
    use super::*;

    #[test]
    fn materialize_sanitizes_newlines_ansi_and_tags_in_conflict_labels() {
        let doc = compute_three_way_merge("a\n", "b\n", "c\n");
        let rendered = doc.materialize("HEAD\n=======\nfake\x1b[31m\u{E0061}", "   \u{202E}\r\n");
        assert!(rendered.starts_with("<<<<<<< HEAD=======fake\n"));
        assert!(rendered.contains(">>>>>>> theirs\n"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{E0061}'));
    }
}
