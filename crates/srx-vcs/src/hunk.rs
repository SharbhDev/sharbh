//! Facade delegating pure Git gutter hunks, staging patches, and permalinks to `shakh::hunk`
//! while keeping `VcsError` signatures and `runtime`-gated `group_hunks_deterministically`.

use crate::VcsError;
pub use shakh::hunk::{
    ChangedFileHunks, GitCommitDraft, GitStashEntry, GutterDiffHunk, GutterHunkKind,
    HostingProvider, LineBlameAnnotation, MAX_GUTTER_DIFF_LINES, MAX_REL_PATH_BYTES,
    compute_gutter_hunks,
};

/// Builds a unified patch suitable for staging one complete gutter hunk via `git apply --cached`.
pub fn build_hunk_stage_patch(rel_path: &str, hunk: &GutterDiffHunk) -> Result<String, VcsError> {
    shakh::hunk::build_hunk_stage_patch(rel_path, hunk).map_err(VcsError::Io)
}

/// Builds a unified patch staging only the selected 1-based working-tree lines inside `hunk`.
pub fn build_line_stage_patch(
    rel_path: &str,
    hunk: &GutterDiffHunk,
    selected_new_lines: &[usize],
) -> Result<String, VcsError> {
    shakh::hunk::build_line_stage_patch(rel_path, hunk, selected_new_lines).map_err(VcsError::Io)
}

/// Reverts one gutter hunk inside `working` text, returning the restored buffer text.
pub fn revert_hunk_in_text(working: &str, hunk: &GutterDiffHunk) -> Result<String, VcsError> {
    shakh::hunk::revert_hunk_in_text(working, hunk).map_err(VcsError::Io)
}

/// Builds a canonical HTTPS permalink for supported Git hosting providers.
pub fn build_hosting_permalink(
    remote_url: &str,
    rev: &str,
    rel_path: &str,
    line_range: Option<(usize, usize)>,
) -> Result<String, VcsError> {
    shakh::hunk::build_hosting_permalink(remote_url, rev, rel_path, line_range)
        .map_err(VcsError::Io)
}

/// Computes a formatting-invariant symbol fingerprint via BLAKE3.
pub fn compute_symbol_fingerprint(
    ast_kind: &str,
    name: &str,
    rel_path: &str,
) -> Result<[u8; 32], VcsError> {
    shakh::hunk::compute_symbol_fingerprint(ast_kind, name, rel_path).map_err(VcsError::Io)
}

#[cfg(feature = "runtime")]
fn is_test_rel_path(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    path.contains("/tests/")
        || path.starts_with("tests/")
        || file_name.starts_with("test_")
        || file_name.contains("_test.")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
}

#[cfg(feature = "runtime")]
fn module_bucket_for_path(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() >= 3 && parts[0] == "crates" {
        return format!("{}/{}", parts[0], parts[1]);
    }
    if parts.len() >= 2 {
        return parts[..parts.len() - 1].join("/");
    }
    ".".to_owned()
}

/// Groups changed file hunks deterministically by module path and test-file pattern
/// (`IntentSource::DeterministicAst`, zero LLM tokens, zero `tree-sitter` dependency).
#[cfg(feature = "runtime")]
pub fn group_hunks_deterministically(
    changes: &[ChangedFileHunks],
) -> Result<Vec<srx_proto::IntentGroup>, VcsError> {
    use std::collections::{BTreeMap, BTreeSet};

    struct Bucket {
        symbols: BTreeSet<String>,
        hunks: BTreeSet<String>,
        tests: BTreeSet<String>,
    }

    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();
    for ch in changes {
        let rel = shakh::hunk::validate_rel_path(&ch.rel_path).map_err(VcsError::Io)?;
        let module = module_bucket_for_path(&rel);
        let entry = buckets.entry(module).or_insert_with(|| Bucket {
            symbols: BTreeSet::new(),
            hunks: BTreeSet::new(),
            tests: BTreeSet::new(),
        });
        if is_test_rel_path(&rel) {
            entry.tests.insert(rel);
        }
        for sym in &ch.symbol_keys {
            if !sym.trim().is_empty() {
                entry.symbols.insert(sym.trim().to_owned());
            }
        }
        for hunk in &ch.hunk_ids {
            if !hunk.trim().is_empty() {
                entry.hunks.insert(hunk.trim().to_owned());
            }
        }
    }

    let mut out = Vec::with_capacity(buckets.len());
    for (module_path, bucket) in buckets {
        let mut h = blake3::Hasher::new();
        h.update(b"intent-group-v1\0");
        h.update(module_path.as_bytes());
        let digest = h.finalize();
        let mut group_id = [0u8; 16];
        group_id.copy_from_slice(&digest.as_bytes()[..16]);
        out.push(srx_proto::IntentGroup {
            group_id,
            module_path,
            symbol_keys: bucket.symbols.into_iter().collect(),
            hunk_ids: bucket.hunks.into_iter().collect(),
            test_paths: bucket.tests.into_iter().collect(),
            source: srx_proto::IntentSource::DeterministicAst,
        });
    }
    Ok(out)
}
