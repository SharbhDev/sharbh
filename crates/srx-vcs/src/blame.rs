//! Rebase-stable AI blame helpers and bounded in-memory blame store (`VCS-05`).

use crate::audit::is_bidi_override;
use crate::schema::validate_canonical_oid;
use crate::{AiBlameSpan, VcsError};
use srx_proto::{ChangeId, Oid};
use std::collections::VecDeque;
use std::sync::Mutex;

const PROMPT_DIGEST_DOMAIN: &[u8] = b"srx:ai-blame:prompt-digest:v1\0";
const MAX_BLAME_SPANS: usize = 16_384;
const MAX_BLAME_PATH_BYTES: usize = 1_024;
const MAX_BLAME_META_BYTES: usize = 256;

fn is_disallowed_blame_char(c: char) -> bool {
    c.is_control()
        || is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{206A}'..='\u{206F}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Calculates a keyed BLAKE3 prompt digest so raw prompts never enter Git or blame logs.
pub fn compute_prompt_digest(key: &[u8; 32], prompt_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(PROMPT_DIGEST_DOMAIN);
    hasher.update(prompt_bytes);
    *hasher.finalize().as_bytes()
}

/// Calculates a rebase-invariant BLAKE3 hash over normalized diff hunks.
pub fn compute_patch_hash(diff_bytes: &[u8]) -> [u8; 32] {
    let text = String::from_utf8_lossy(diff_bytes);
    let mut hasher = blake3::Hasher::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with("commit ")
            || line.starts_with("Author:")
            || line.starts_with("AuthorDate:")
            || line.starts_with("Commit:")
            || line.starts_with("CommitDate:")
            || line.starts_with("Date:")
            || line.starts_with("index ")
            || line.starts_with("diff --git ")
        {
            continue;
        }
        // Drop volatile line-number offsets inside hunk headers so rebases preserve the hash.
        if let Some(rest) = line.strip_prefix("@@") {
            let context = rest
                .split_once("@@")
                .map(|(_, ctx)| ctx.trim())
                .unwrap_or("");
            hasher.update(b"@@ ");
            hasher.update(context.as_bytes());
            hasher.update(b"\n");
            continue;
        }
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    *hasher.finalize().as_bytes()
}

/// Extracts a 16-byte [`ChangeId`] from a `Sharbh-Change-Id:` or `Change-Id:` commit trailer.
pub fn extract_change_id_from_message(message: &str) -> Option<ChangeId> {
    for line in message.lines().rev() {
        let trimmed = line.trim();
        let Some(hex) = trimmed
            .strip_prefix("Sharbh-Change-Id:")
            .or_else(|| trimmed.strip_prefix("Change-Id:"))
            .map(str::trim)
        else {
            continue;
        };
        if hex.len() != 32 {
            continue;
        }
        let mut out = [0u8; 16];
        let b = hex.as_bytes();
        let mut ok = true;
        for i in 0..16 {
            match (nibble(b[i * 2]), nibble(b[i * 2 + 1])) {
                (Some(hi), Some(lo)) => out[i] = (hi << 4) | lo,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return Some(ChangeId(out));
        }
    }
    None
}

/// Storage-independent index for line-level [`AiBlameSpan`] records.
pub trait AiBlameStore: Send + Sync {
    fn record_span(&self, span: AiBlameSpan) -> Result<(), VcsError>;
    fn lookup_by_commit(&self, file_path: &str, commit: &Oid)
    -> Result<Vec<AiBlameSpan>, VcsError>;
    fn lookup_by_change_id(
        &self,
        file_path: &str,
        change_id: &ChangeId,
    ) -> Result<Vec<AiBlameSpan>, VcsError>;
    fn lookup_by_patch_hash(
        &self,
        file_path: &str,
        patch_hash: &[u8; 32],
    ) -> Result<Vec<AiBlameSpan>, VcsError>;
}

/// Bounded in-memory [`AiBlameStore`] with FIFO eviction.
#[derive(Default)]
pub struct InMemoryAiBlameIndex {
    spans: Mutex<VecDeque<AiBlameSpan>>,
}

impl InMemoryAiBlameIndex {
    /// Creates an empty in-memory blame index.
    pub fn new() -> Self {
        Self::default()
    }
}

impl AiBlameStore for InMemoryAiBlameIndex {
    fn record_span(&self, span: AiBlameSpan) -> Result<(), VcsError> {
        validate_canonical_oid(&span.commit_oid)?;
        if span.line_start == 0 || span.line_start > span.line_end {
            return Err(VcsError::Io("invalid blame line range".to_owned()));
        }
        if span.file_path.is_empty()
            || span.file_path.len() > MAX_BLAME_PATH_BYTES
            || span.file_path.trim() != span.file_path
            || span.file_path.starts_with('/')
            || span.file_path.starts_with('\\')
            || span.file_path.contains('\\')
            || span
                .file_path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
            || span.file_path.chars().any(is_disallowed_blame_char)
        {
            return Err(VcsError::Io("invalid blame file path".to_owned()));
        }
        for meta in [span.model_id.as_deref(), span.verification_tier.as_deref()]
            .into_iter()
            .flatten()
        {
            if meta.is_empty()
                || meta.len() > MAX_BLAME_META_BYTES
                || meta.trim() != meta
                || meta.chars().any(is_disallowed_blame_char)
            {
                return Err(VcsError::Io("invalid blame metadata field".to_owned()));
            }
        }
        let mut guard = self
            .spans
            .lock()
            .map_err(|_| VcsError::Io("blame index lock failed after a thread panic".to_owned()))?;
        while guard.len() >= MAX_BLAME_SPANS {
            let _ = guard.pop_front();
        }
        guard.push_back(span);
        Ok(())
    }

    fn lookup_by_commit(
        &self,
        file_path: &str,
        commit: &Oid,
    ) -> Result<Vec<AiBlameSpan>, VcsError> {
        validate_canonical_oid(commit)?;
        let guard = self
            .spans
            .lock()
            .map_err(|_| VcsError::Io("blame index lock failed after a thread panic".to_owned()))?;
        Ok(guard
            .iter()
            .filter(|s| s.file_path == file_path && s.commit_oid == *commit)
            .cloned()
            .collect())
    }

    fn lookup_by_change_id(
        &self,
        file_path: &str,
        change_id: &ChangeId,
    ) -> Result<Vec<AiBlameSpan>, VcsError> {
        let guard = self
            .spans
            .lock()
            .map_err(|_| VcsError::Io("blame index lock failed after a thread panic".to_owned()))?;
        Ok(guard
            .iter()
            .filter(|s| s.file_path == file_path && s.change_id == *change_id)
            .cloned()
            .collect())
    }

    fn lookup_by_patch_hash(
        &self,
        file_path: &str,
        patch_hash: &[u8; 32],
    ) -> Result<Vec<AiBlameSpan>, VcsError> {
        let guard = self
            .spans
            .lock()
            .map_err(|_| VcsError::Io("blame index lock failed after a thread panic".to_owned()))?;
        Ok(guard
            .iter()
            .filter(|s| s.file_path == file_path && s.patch_hash == *patch_hash)
            .cloned()
            .collect())
    }
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthorKind;
    use srx_proto::RepoHashAlgo;

    fn mk_span(file_path: &str, model_id: Option<&str>, tier: Option<&str>) -> AiBlameSpan {
        AiBlameSpan {
            change_id: ChangeId([0x22; 16]),
            commit_oid: Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [0x11; 32],
            },
            file_path: file_path.to_owned(),
            line_start: 1,
            line_end: 5,
            author_kind: AuthorKind::Agent,
            model_id: model_id.map(str::to_owned),
            session_id: None,
            turn_seq: None,
            prompt_digest: Some([0x33; 32]),
            patch_hash: [0x44; 32],
            verification_tier: tier.map(str::to_owned),
        }
    }

    #[test]
    fn rejects_non_canonical_paths_unicode_tags_and_empty_or_untrimmed_meta() {
        let index = InMemoryAiBlameIndex::new();
        for bad_path in [
            "./src/lib.rs",
            "src/./lib.rs",
            "src//lib.rs",
            "src/lib.rs/",
            " src/lib.rs",
            "src/lib\u{E0041}.rs",
        ] {
            assert!(
                index.record_span(mk_span(bad_path, None, None)).is_err(),
                "expected rejection for path {bad_path:?}"
            );
        }

        for bad_meta in ["", "   ", " model", "model ", "model\u{E0041}"] {
            assert!(
                index
                    .record_span(mk_span("src/lib.rs", Some(bad_meta), None))
                    .is_err()
            );
            assert!(
                index
                    .record_span(mk_span("src/lib.rs", None, Some(bad_meta)))
                    .is_err()
            );
        }

        assert!(
            index
                .record_span(mk_span("src/lib.rs", Some("model-1"), Some("tier-1")))
                .is_ok()
        );
    }
}
