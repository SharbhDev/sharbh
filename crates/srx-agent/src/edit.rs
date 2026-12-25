//! Hash-anchored line editing with 3-char Crockford tags and 2-retry escalation (`V-AGT-03, 17`).

use crate::AgentError;
use sha2::{Digest, Sha256};

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Fallback edit mode activated after two consecutive stale hash-anchor retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditFallbackMode {
    HashAnchored,
    ApplyPatch,
}

/// Line mutation checked against a truncated SHA-256 line digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashAnchoredEdit {
    pub file_id: String,
    pub start_line: u32,
    pub end_line: u32,
    pub expected_line_hash: [u8; 8],
    pub expected_tag: [u8; 3],
    pub replacement: String,
}

/// Result returned when an edit succeeds or supplies fresh anchors after rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashAnchorOutcome {
    pub updated_content: String,
    pub fallback_mode: EditFallbackMode,
    pub stale_retries: u8,
}

/// Fresh anchor descriptor returned when an edit is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshAnchor {
    pub line: u32,
    pub hash: [u8; 8],
    pub tag: [u8; 3],
}

/// Computes the 8-byte truncated SHA-256 hash and 3-char Crockford tag for one normalized line.
pub fn compute_line_anchor(line: &str) -> ([u8; 8], [u8; 3]) {
    let normalized = line.trim();
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hash = [0u8; 8];
    hash.copy_from_slice(&digest[..8]);
    let b0 = usize::from(hash[0] & 0x1f);
    let b1 = usize::from(hash[1] & 0x1f);
    let b2 = usize::from(hash[2] & 0x1f);
    let tag = [CROCKFORD[b0], CROCKFORD[b1], CROCKFORD[b2]];
    (hash, tag)
}

/// Computes fresh anchors for every 1-based line in `content`.
pub fn fresh_anchors(content: &str) -> Vec<FreshAnchor> {
    content
        .lines()
        .enumerate()
        .map(|(idx, line)| {
            let (hash, tag) = compute_line_anchor(line);
            FreshAnchor {
                line: (idx as u32).saturating_add(1),
                hash,
                tag,
            }
        })
        .collect()
}

/// Applies `edit` only when the anchor matches, escalating to `ApplyPatch` after 2 stale retries.
pub fn apply_hash_anchored_edit(
    content: &str,
    edit: &HashAnchoredEdit,
    prior_stale_retries: u8,
) -> Result<HashAnchorOutcome, (AgentError, EditFallbackMode, Vec<FreshAnchor>)> {
    let mut lines: Vec<&str> = content.lines().collect();
    if edit.start_line == 0 || edit.end_line < edit.start_line {
        let retries = prior_stale_retries.saturating_add(1);
        let mode = fallback_for_retries(retries);
        return Err((
            AgentError::StaleAnchor {
                line: edit.start_line,
            },
            mode,
            fresh_anchors(content),
        ));
    }
    let start_idx = (edit.start_line - 1) as usize;
    let end_idx = (edit.end_line - 1) as usize;
    if end_idx >= lines.len() {
        let retries = prior_stale_retries.saturating_add(1);
        let mode = fallback_for_retries(retries);
        return Err((
            AgentError::StaleAnchor {
                line: edit.start_line,
            },
            mode,
            fresh_anchors(content),
        ));
    }

    let (actual_hash, actual_tag) = compute_line_anchor(lines[start_idx]);
    if actual_hash != edit.expected_line_hash || actual_tag != edit.expected_tag {
        let retries = prior_stale_retries.saturating_add(1);
        let mode = fallback_for_retries(retries);
        return Err((
            AgentError::StaleAnchor {
                line: edit.start_line,
            },
            mode,
            fresh_anchors(content),
        ));
    }

    let eol = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut out_lines: Vec<String> = lines[..start_idx].iter().map(|s| (*s).to_owned()).collect();
    out_lines.extend(edit.replacement.lines().map(str::to_owned));
    out_lines.extend(lines.drain(end_idx + 1..).map(str::to_owned));
    let mut updated = out_lines.join(eol);
    if content.ends_with('\n') && !out_lines.is_empty() {
        updated.push_str(eol);
    }
    Ok(HashAnchorOutcome {
        updated_content: updated,
        fallback_mode: EditFallbackMode::HashAnchored,
        stale_retries: 0,
    })
}

fn fallback_for_retries(retries: u8) -> EditFallbackMode {
    if retries >= 2 {
        EditFallbackMode::ApplyPatch
    } else {
        EditFallbackMode::HashAnchored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_trailing_blank_lines_and_blank_line_replacements() {
        let content = "alpha\nbeta\n\n";
        let (hash, tag) = compute_line_anchor("alpha");
        let edit = HashAnchoredEdit {
            file_id: "doc.txt".to_owned(),
            start_line: 1,
            end_line: 1,
            expected_line_hash: hash,
            expected_tag: tag,
            replacement: "ALPHA".to_owned(),
        };
        let out = apply_hash_anchored_edit(content, &edit, 0)
            .unwrap_or_else(|e| panic!("edit failed: {:?}", e.0));
        assert_eq!(out.updated_content, "ALPHA\nbeta\n\n");

        let content2 = "alpha\nbeta\n";
        let (hash2, tag2) = compute_line_anchor("beta");
        let blank_edit = HashAnchoredEdit {
            file_id: "doc.txt".to_owned(),
            start_line: 2,
            end_line: 2,
            expected_line_hash: hash2,
            expected_tag: tag2,
            replacement: "\n".to_owned(),
        };
        let out2 = apply_hash_anchored_edit(content2, &blank_edit, 0)
            .unwrap_or_else(|e| panic!("blank edit failed: {:?}", e.0));
        assert_eq!(out2.updated_content, "alpha\n\n");

        let crlf = "alpha\r\nbeta\r\n\r\n";
        let out_crlf = apply_hash_anchored_edit(crlf, &edit, 0)
            .unwrap_or_else(|e| panic!("crlf edit failed: {:?}", e.0));
        assert_eq!(out_crlf.updated_content, "ALPHA\r\nbeta\r\n\r\n");

        let single_blank = "\n";
        let (hb, tb) = compute_line_anchor("");
        let keep_blank = HashAnchoredEdit {
            file_id: "blank.txt".to_owned(),
            start_line: 1,
            end_line: 1,
            expected_line_hash: hb,
            expected_tag: tb,
            replacement: "\n".to_owned(),
        };
        let out_blank = apply_hash_anchored_edit(single_blank, &keep_blank, 0)
            .unwrap_or_else(|e| panic!("single blank failed: {:?}", e.0));
        assert_eq!(out_blank.updated_content, "\n");
    }
}
