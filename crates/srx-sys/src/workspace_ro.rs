//! Root-confined pure-Rust read-only workspace tools shared by `srxd` and `srx-agent` (`FF-039`).
//!
//! Enforces non-symlink root confinement (`ConfinedDir`), blocks traversal, and denies
//! sensitive credential, VCS, and keychain paths across all four read-only operations.

use crate::fs::validate_rel_components;
use crate::{ConfinedDir, NativeFs, OsFs, SysError};
use std::path::Path;

/// Default maximum bytes returned by [`read_file_ro`] (`256 KiB`).
pub const DEFAULT_RO_MAX_READ_BYTES: u64 = 256 * 1024;
/// Default maximum directory entries returned by [`list_dir_ro`].
pub const DEFAULT_RO_MAX_LIST_ENTRIES: usize = 500;
/// Default maximum paths returned by [`glob_files_ro`].
pub const DEFAULT_RO_MAX_GLOB_RESULTS: usize = 500;
/// Default maximum matches returned by [`grep_search_ro`].
pub const DEFAULT_RO_MAX_GREP_MATCHES: usize = 200;
/// Default maximum directory recursion depth for workspace walks.
pub const DEFAULT_RO_MAX_WALK_DEPTH: usize = 32;
/// Hard ceiling on bytes returned by [`read_file_ro`] or scanned per file in [`grep_search_ro`] (`1 MiB`).
pub const HARD_MAX_RO_READ_BYTES: u64 = 1024 * 1024;
/// Hard ceiling on entries returned by [`list_dir_ro`].
pub const HARD_MAX_RO_LIST_ENTRIES: usize = 2_000;
/// Hard ceiling on paths returned by [`glob_files_ro`].
pub const HARD_MAX_RO_GLOB_RESULTS: usize = 2_000;
/// Hard ceiling on matches returned by [`grep_search_ro`].
pub const HARD_MAX_RO_GREP_MATCHES: usize = 1_000;
/// Hard ceiling on regular files collected during a workspace walk.
pub const MAX_RO_WALK_FILES: usize = 20_000;
/// Hard ceiling on directory entries scanned before sorting in [`list_dir_ro`].
pub const MAX_RO_LIST_SCAN_ENTRIES: usize = MAX_RO_WALK_FILES;
/// Hard ceiling on directories visited during a workspace walk.
pub const MAX_RO_WALK_DIRS: usize = 4_000;
/// Hard ceiling on glob pattern length in UTF-8 bytes.
pub const MAX_GLOB_PATTERN_BYTES: usize = 512;
/// Hard ceiling on grep literal query length in UTF-8 bytes.
pub const MAX_GREP_QUERY_BYTES: usize = 1_024;
/// Hard ceiling on UTF-8 bytes returned for a single matched grep line.
pub const MAX_GREP_LINE_BYTES: usize = 4_096;

/// Dependency and build directories. A walk visits them last, so that they cannot use up
/// [`MAX_RO_WALK_FILES`] or [`MAX_RO_WALK_DIRS`] before the files of the project.
const LATE_WALK_DIRS: &[&str] = &["node_modules", "target", ".venv", "venv"];

const DENIED_EXACT_NAMES: &[&str] = &[
    ".env",
    ".envrc",
    ".git",
    ".ssh",
    ".aws",
    ".azure",
    ".gcp",
    ".gnupg",
    ".kube",
    ".docker",
    ".srx",
    ".claude",
    ".codex",
    ".gemini",
    ".pgpass",
    ".my.cnf",
    ".vault-token",
    ".htpasswd",
    ".secret",
    ".secrets",
    "id_rsa",
    "id_dsa",
    "id_ed25519",
    "id_ed25519_sk",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_xmss",
    "authorized_keys",
    "known_hosts",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "chat.db",
    "credentials",
    "credentials.json",
    "service-account.json",
    "application_default_credentials.json",
];

const DENIED_EXTENSIONS: &[&str] = &[
    ".pem",
    ".key",
    ".p8",
    ".p12",
    ".pfx",
    ".jks",
    ".jwk",
    ".kdb",
    ".kdbx",
    ".keychain",
    ".keychain-db",
];

/// Returns `true` when `rel_path` targets a sensitive credential, VCS, or keychain path.
pub fn is_denied_ro_path(rel_path: &str) -> bool {
    for raw_seg in rel_path.split(['/', '\\']) {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg.chars().all(|c| c == '.' || c == ' ') {
            return true;
        }
        let seg = raw_seg.trim().trim_end_matches('.').to_ascii_lowercase();
        if seg.is_empty() {
            return true;
        }
        if DENIED_EXACT_NAMES.contains(&seg.as_str()) {
            return true;
        }
        if seg.starts_with(".env.")
            || seg.starts_with("secrets.")
            || seg.ends_with(".env")
            || seg.ends_with(".secrets")
        {
            return true;
        }
        if DENIED_EXTENSIONS.iter().any(|ext| seg.ends_with(ext)) {
            return true;
        }
    }
    false
}

/// Output returned by [`read_file_ro`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadFileRoOutput {
    pub content: String,
    pub total_lines: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub truncated: bool,
    /// True when the read stopped inside the final line, so that line is kept
    /// but cut. Only a lone line is kept; a split line after others is dropped.
    pub last_line_cut: bool,
}

/// One literal substring match returned by [`grep_search_ro`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrepMatchRo {
    pub rel_path: String,
    pub line_no: usize,
    pub line: String,
}

/// Outcome of a [`grep_search_ro`] walk. `matches` holds the hits. The other
/// fields count what the walk could not fully cover. The caller uses them to
/// tell whether a short or empty result means "no match" or "some files were
/// not searched". `skipped_utf16` counts files that look like UTF-16 text (a
/// byte order mark) and were dropped for holding NUL bytes; other binary files
/// are skipped silently and not counted. `lossy_non_utf8` counts
/// files that are not valid UTF-8, such as Latin-1; the walk searched them with
/// replacement characters. `truncated_large` counts files larger than the
/// per-file read limit. `truncated_lines` counts matched lines that the output
/// shortened. The `walk_*` flags report that the walk stopped at a files,
/// folders, or depth safety limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrepSearchRo {
    pub matches: Vec<GrepMatchRo>,
    pub skipped_utf16: usize,
    pub lossy_non_utf8: usize,
    pub truncated_large: usize,
    pub truncated_lines: usize,
    pub walk_files_capped: bool,
    pub walk_dirs_capped: bool,
    pub walk_depth_capped: bool,
}

fn validate_rel_allow_dot(rel_path: &str) -> Result<Vec<String>, SysError> {
    if rel_path.is_empty() || rel_path == "." {
        return Ok(Vec::new());
    }
    let parts = validate_rel_components(rel_path)?;
    if is_denied_ro_path(&parts.join("/")) {
        return Err(SysError::PathTraversal(format!(
            "sensitive read-only path denied: {rel_path}"
        )));
    }
    Ok(parts)
}

fn resolve_existing_dir(
    root: &ConfinedDir,
    parts: &[String],
) -> Result<std::path::PathBuf, SysError> {
    let mut cur = root.as_path().to_path_buf();
    for seg in parts {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SysError::NotFound(parts.join("/"))
            } else {
                SysError::Io(format!("stat {}: {e}", parts.join("/")))
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "symlink rejected: {}",
                cur.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(SysError::Io(format!("not a directory: {}", cur.display())));
        }
    }
    Ok(cur)
}

/// Reads a bounded regular file strictly beneath `root`, denying symlinks and sensitive paths.
pub fn read_file_ro(
    root: &ConfinedDir,
    rel_path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_bytes: u64,
) -> Result<ReadFileRoOutput, SysError> {
    let parts = validate_rel_components(rel_path)?;
    let norm = parts.join("/");
    if is_denied_ro_path(&norm) {
        return Err(SysError::PathTraversal(format!(
            "sensitive read-only path denied: {rel_path}"
        )));
    }
    let cap = max_bytes.clamp(1, HARD_MAX_RO_READ_BYTES);
    let mut bytes = NativeFs.read_capped_under(root, &norm, cap.saturating_add(1))?;
    let truncated = bytes.len() as u64 > cap;
    if truncated {
        bytes.truncate(cap as usize);
        // Step back to a UTF-8 char boundary so a split multibyte char is not
        // shown as a replacement character.
        let valid = match std::str::from_utf8(&bytes) {
            // An invalid byte earlier in the file is not a cut character.
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            _ => bytes.len(),
        };
        bytes.truncate(valid);
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    // A read cut at the byte cap can split the final line. With other lines
    // before it, drop that partial line so it does not look complete. When it
    // is the only line (minified JS, JSON), keep it rather than return nothing
    // and mark it cut; either way the caller reports the cap.
    let mut last_line_cut = false;
    if truncated && !text.ends_with('\n') {
        if lines.len() > 1 {
            lines.pop();
        } else {
            last_line_cut = true;
        }
    }
    let total_lines = lines.len();
    let start = start_line.unwrap_or(1).max(1);
    let end = end_line.unwrap_or(total_lines).min(total_lines);
    let mut content = String::new();
    if start <= end {
        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            if line_no < start || line_no > end {
                continue;
            }
            content.push_str(line);
            content.push('\n');
        }
    }
    Ok(ReadFileRoOutput {
        content,
        total_lines,
        start_line: start,
        end_line: if start <= end {
            end
        } else {
            start.saturating_sub(1)
        },
        truncated,
        last_line_cut,
    })
}

/// Lists non-symlink, non-sensitive entries inside a directory strictly beneath `root`.
pub fn list_dir_ro(
    root: &ConfinedDir,
    rel_path: Option<&str>,
    max_entries: usize,
) -> Result<Vec<String>, SysError> {
    let parts = validate_rel_allow_dot(rel_path.unwrap_or("."))?;
    let dir = resolve_existing_dir(root, &parts)?;
    let rd = std::fs::read_dir(&dir)
        .map_err(|e| SysError::Io(format!("read_dir {}: {e}", dir.display())))?;
    let cap = max_entries.clamp(1, HARD_MAX_RO_LIST_ENTRIES);
    let mut scanned = 0usize;
    let mut out = Vec::new();
    for entry in rd {
        if scanned >= MAX_RO_LIST_SCAN_ENTRIES {
            break;
        }
        scanned = scanned.saturating_add(1);
        let entry = entry.map_err(|e| SysError::Io(format!("dir entry: {e}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_denied_ro_path(&name) {
            continue;
        }
        let ft = entry
            .file_type()
            .map_err(|e| SysError::Io(format!("file_type {name}: {e}")))?;
        if ft.is_symlink() {
            continue;
        }
        let mut label = name;
        if ft.is_dir() {
            label.push('/');
        }
        out.push(label);
    }
    out.sort();
    out.truncate(cap);
    Ok(out)
}

fn validate_glob_pattern(pattern: &str) -> Result<(), SysError> {
    if pattern.is_empty()
        || pattern.len() > MAX_GLOB_PATTERN_BYTES
        || pattern.contains('\0')
        || pattern.contains("..")
        || pattern.contains(':')
        || pattern.starts_with('/')
        || pattern.starts_with('\\')
        || pattern
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(SysError::PathTraversal(format!(
            "invalid glob pattern: {pattern}"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum GlobTok {
    /// `**/` — zero or more directory segments ending with `/`.
    DoubleStarSlash,
    /// `**` — zero or more characters including `/`.
    DoubleStar,
    /// `*` — zero or more non-`/` characters.
    Star,
    /// `?` — exactly one non-`/` character.
    AnyNonSlash,
    /// Exact literal character.
    Lit(char),
}

fn tokenize_glob(pattern: &str) -> Vec<GlobTok> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut toks = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                if i + 2 < chars.len() && chars[i + 2] == '/' {
                    toks.push(GlobTok::DoubleStarSlash);
                    i += 3;
                } else {
                    toks.push(GlobTok::DoubleStar);
                    i += 2;
                }
            } else {
                toks.push(GlobTok::Star);
                i += 1;
            }
        } else if chars[i] == '?' {
            toks.push(GlobTok::AnyNonSlash);
            i += 1;
        } else {
            toks.push(GlobTok::Lit(chars[i]));
            i += 1;
        }
    }
    toks
}

/// Pure-Rust O(|pattern| * |text|) glob matcher over pre-tokenized patterns.
fn glob_match_tokens(toks: &[GlobTok], text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    // `dp[i][j]` = `toks[0..i]` matches `chars[0..j]`.
    let mut prev = vec![false; n + 1];
    prev[0] = true;

    for &tok in toks {
        let mut curr = vec![false; n + 1];
        match tok {
            GlobTok::DoubleStarSlash => {
                // Zero segments (`curr[j] |= prev[j]`), or consume up to and including any `/`.
                let mut seen_match_before_slash = prev[0];
                curr[0] = prev[0];
                for j in 1..=n {
                    if chars[j - 1] == '/' && seen_match_before_slash {
                        curr[j] = true;
                    }
                    if prev[j] {
                        curr[j] = true;
                        seen_match_before_slash = true;
                    }
                }
            }
            GlobTok::DoubleStar => {
                let mut matched = false;
                for j in 0..=n {
                    matched = matched || prev[j];
                    curr[j] = matched;
                }
            }
            GlobTok::Star => {
                let mut matched = false;
                for j in 0..=n {
                    if j > 0 && chars[j - 1] == '/' {
                        matched = false;
                    }
                    matched = matched || prev[j];
                    curr[j] = matched;
                }
            }
            GlobTok::AnyNonSlash => {
                for j in 1..=n {
                    if prev[j - 1] && chars[j - 1] != '/' {
                        curr[j] = true;
                    }
                }
            }
            GlobTok::Lit(expected) => {
                for j in 1..=n {
                    if prev[j - 1] && chars[j - 1] == expected {
                        curr[j] = true;
                    }
                }
            }
        }
        prev = curr;
    }
    prev[n]
}

/// Reports which safety limit, if any, stopped a directory walk early.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WalkCaps {
    files_capped: bool,
    dirs_capped: bool,
    depth_capped: bool,
}

fn collect_regular_files(
    root: &ConfinedDir,
    start_dir: &Path,
    start_rel: &str,
    max_depth: usize,
    max_files: usize,
) -> Result<(Vec<String>, WalkCaps), SysError> {
    let mut files = Vec::new();
    let mut caps = WalkCaps::default();
    let mut visited_dirs = 0usize;
    // Each entry carries whether it sits inside a late dependency directory.
    let mut stack = vec![(start_dir.to_path_buf(), start_rel.to_owned(), 0usize, false)];
    let mut late = Vec::new();
    let mut file_cap_reached = false;
    while let Some((dir, rel_prefix, depth, in_late)) = stack.pop().or_else(|| late.pop()) {
        if visited_dirs >= MAX_RO_WALK_DIRS {
            break;
        }
        visited_dirs = visited_dirs.saturating_add(1);
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut children = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if is_denied_ro_path(&child_rel) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            children.push((entry.path(), child_rel, ft.is_dir(), ft.is_file()));
        }
        children.sort_by(|a, b| a.1.cmp(&b.1));
        for (path, child_rel, is_dir, is_file) in children.into_iter().rev() {
            if is_dir {
                let name = child_rel.rsplit('/').next().unwrap_or_default();
                let this_late = LATE_WALK_DIRS.contains(&name);
                let child_late = in_late || this_late;
                if depth >= max_depth {
                    // A project directory left out by the depth limit is worth a
                    // note; one inside a dependency directory is not.
                    if !child_late {
                        caps.depth_capped = true;
                    }
                } else if visited_dirs + stack.len() + late.len() >= MAX_RO_WALK_DIRS {
                    if !child_late {
                        caps.dirs_capped = true;
                    }
                } else {
                    // Dependency and build directories wait in `late`, so a large
                    // node_modules cannot use up the limit before the project.
                    let queue = if this_late { &mut late } else { &mut stack };
                    queue.push((path, child_rel, depth + 1, child_late));
                }
            } else if is_file {
                // Probe one file past the limit. Set files_capped only when a
                // file really remained unvisited, not when the walk found
                // exactly max_files and nothing was left. A file inside a
                // dependency directory does not set the flag.
                if files.len() >= max_files {
                    if !in_late {
                        caps.files_capped = true;
                    }
                    file_cap_reached = true;
                    break;
                }
                files.push(child_rel);
            }
        }
        if file_cap_reached {
            break;
        }
    }
    // A project directory still queued means the walk stopped before it.
    if stack.iter().chain(late.iter()).any(|e| !e.3) {
        caps.dirs_capped = true;
    }
    let _ = root;
    files.sort();
    Ok((files, caps))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Finds regular files strictly beneath `root` matching `pattern` (`*`, `**`, `?`).
pub fn glob_files_ro(
    root: &ConfinedDir,
    pattern: &str,
    max_results: usize,
) -> Result<Vec<String>, SysError> {
    validate_glob_pattern(pattern)?;
    let norm_pat = pattern.replace('\\', "/");
    let toks = tokenize_glob(&norm_pat);
    let (files, _) = collect_regular_files(
        root,
        root.as_path(),
        "",
        DEFAULT_RO_MAX_WALK_DEPTH,
        MAX_RO_WALK_FILES,
    )?;
    let cap = max_results.clamp(1, HARD_MAX_RO_GLOB_RESULTS);
    let mut out = Vec::new();
    for rel in files {
        if glob_match_tokens(&toks, &rel) {
            out.push(rel);
            if out.len() >= cap {
                break;
            }
        }
    }
    Ok(out)
}

/// Performs deterministic literal substring search beneath `root`, skipping sensitive and binary files.
pub fn grep_search_ro(
    root: &ConfinedDir,
    query: &str,
    rel_path: Option<&str>,
    max_matches: usize,
    max_file_bytes: u64,
) -> Result<GrepSearchRo, SysError> {
    if query.is_empty() {
        return Err(SysError::Io("grep query must not be empty".to_owned()));
    }
    if query.len() > MAX_GREP_QUERY_BYTES || query.contains('\0') {
        return Err(SysError::PathTraversal(
            "invalid grep query length or NUL byte".to_owned(),
        ));
    }
    let parts = validate_rel_allow_dot(rel_path.unwrap_or("."))?;
    let (targets, walk_caps) = if parts.is_empty() {
        collect_regular_files(
            root,
            root.as_path(),
            "",
            DEFAULT_RO_MAX_WALK_DEPTH,
            MAX_RO_WALK_FILES,
        )?
    } else {
        let joined = parts.join("/");
        let parent_dir = resolve_existing_dir(root, &parts[..parts.len() - 1])?;
        let candidate = parent_dir.join(&parts[parts.len() - 1]);
        let meta = std::fs::symlink_metadata(&candidate).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SysError::NotFound(joined.clone())
            } else {
                SysError::Io(format!("stat {joined}: {e}"))
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "symlink rejected: {joined}"
            )));
        }
        if meta.file_type().is_file() {
            (vec![joined], WalkCaps::default())
        } else if meta.file_type().is_dir() {
            collect_regular_files(
                root,
                &candidate,
                &joined,
                DEFAULT_RO_MAX_WALK_DEPTH,
                MAX_RO_WALK_FILES,
            )?
        } else {
            return Ok(GrepSearchRo::default());
        }
    };

    let cap = max_matches.clamp(1, HARD_MAX_RO_GREP_MATCHES);
    let file_cap = max_file_bytes.clamp(1, HARD_MAX_RO_READ_BYTES);
    let mut matches = Vec::new();
    let mut skipped_utf16 = 0usize;
    let mut lossy_non_utf8 = 0usize;
    let mut truncated_large = 0usize;
    let mut truncated_lines = 0usize;
    for rel in targets {
        if is_denied_ro_path(&rel) {
            continue;
        }
        let Ok(bytes) = NativeFs.read_capped_under(root, &rel, file_cap) else {
            continue;
        };
        if bytes.contains(&0) {
            // A NUL byte marks a binary file. Most projects hold images and
            // build output, so counting every binary file would add a note to
            // almost every search. Report only files that look like UTF-16 text
            // (a byte order mark), where a real text match could hide; skip
            // other binary files silently, as before.
            if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
                skipped_utf16 += 1;
            }
            continue;
        }
        let cut_at_cap = bytes.len() as u64 >= file_cap
            && std::fs::metadata(root.as_path().join(&rel))
                .map(|m| m.len() > bytes.len() as u64)
                .unwrap_or(false);
        if cut_at_cap {
            truncated_large += 1;
        }
        if let Err(e) = std::str::from_utf8(&bytes) {
            // A read cut at the cap can split a valid multi-byte character at
            // the end. That is an incomplete final character (error_len() is
            // None), not a non-UTF-8 file, so do not report it as one.
            if !(cut_at_cap && e.error_len().is_none()) {
                lossy_non_utf8 += 1;
            }
        }
        let text = String::from_utf8_lossy(&bytes);
        for (idx, line) in text.lines().enumerate() {
            if line.contains(query) {
                let shown = truncate_utf8_bytes(line, MAX_GREP_LINE_BYTES);
                if shown.len() < line.len() {
                    truncated_lines += 1;
                }
                matches.push(GrepMatchRo {
                    rel_path: rel.clone(),
                    line_no: idx + 1,
                    line: shown.to_owned(),
                });
                if matches.len() >= cap {
                    return Ok(GrepSearchRo {
                        matches,
                        skipped_utf16,
                        lossy_non_utf8,
                        truncated_large,
                        truncated_lines,
                        walk_files_capped: walk_caps.files_capped,
                        walk_dirs_capped: walk_caps.dirs_capped,
                        walk_depth_capped: walk_caps.depth_capped,
                    });
                }
            }
        }
    }
    Ok(GrepSearchRo {
        matches,
        skipped_utf16,
        lossy_non_utf8,
        truncated_large,
        truncated_lines,
        walk_files_capped: walk_caps.files_capped,
        walk_dirs_capped: walk_caps.dirs_capped,
        walk_depth_capped: walk_caps.depth_capped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_root() -> std::path::PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-sys-workspace-ro-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir temp: {e}"));
        dir
    }

    #[test]
    fn denies_sensitive_paths_across_all_ro_tools() {
        let root_dir = temp_root();
        let sensitive = [
            ".env",
            ".env.local",
            ".git/config",
            ".ssh/id_ed25519",
            "certs/server.pem",
            "login.keychain-db",
            "secrets.yaml",
        ];
        for rel in sensitive {
            let full = root_dir.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir parent: {e}"));
            }
            fs::write(&full, "needle SECRET_VALUE").unwrap_or_else(|e| panic!("write {rel}: {e}"));
        }
        fs::create_dir_all(root_dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        fs::write(root_dir.join("src/main.rs"), "alpha\nneedle beta\ngamma\n")
            .unwrap_or_else(|e| panic!("write main.rs: {e}"));

        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));
        for rel in sensitive {
            assert!(is_denied_ro_path(rel), "expected denied: {rel}");
            assert!(matches!(
                read_file_ro(&root, rel, None, None, DEFAULT_RO_MAX_READ_BYTES),
                Err(SysError::PathTraversal(_))
            ));
        }

        let entries = list_dir_ro(&root, None, DEFAULT_RO_MAX_LIST_ENTRIES)
            .unwrap_or_else(|e| panic!("list_dir_ro: {e}"));
        assert_eq!(entries, vec!["certs/".to_owned(), "src/".to_owned()]);
        let cert_entries = list_dir_ro(&root, Some("certs"), DEFAULT_RO_MAX_LIST_ENTRIES)
            .unwrap_or_else(|e| panic!("list_dir_ro certs: {e}"));
        assert!(cert_entries.is_empty());

        let globbed = glob_files_ro(&root, "**/*.rs", DEFAULT_RO_MAX_GLOB_RESULTS)
            .unwrap_or_else(|e| panic!("glob_files_ro: {e}"));
        assert_eq!(globbed, vec!["src/main.rs".to_owned()]);

        let found = grep_search_ro(
            &root,
            "needle",
            None,
            DEFAULT_RO_MAX_GREP_MATCHES,
            64 * 1024,
        )
        .unwrap_or_else(|e| panic!("grep_search_ro: {e}"));
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].rel_path, "src/main.rs");
        assert_eq!(found.matches[0].line_no, 2);

        let sliced = read_file_ro(&root, "src/main.rs", Some(2), Some(2), 1024)
            .unwrap_or_else(|e| panic!("read_file_ro: {e}"));
        assert_eq!(sliced.content, "needle beta\n");
        assert_eq!(sliced.total_lines, 3);
        assert!(!sliced.truncated);

        assert!(read_file_ro(&root, "../etc/passwd", None, None, 1024).is_err());
        assert!(glob_files_ro(&root, "../**/*.rs", 10).is_err());

        let _ = fs::remove_dir_all(&root_dir);
    }

    #[cfg(unix)]
    #[test]
    fn missing_file_reports_not_found_not_escape() {
        let root_dir = temp_root();
        fs::create_dir_all(root_dir.join("src")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));
        // A missing file inside the workspace is not found, not an escape.
        let err = match read_file_ro(&root, "src/missing.rs", None, None, 1024) {
            Ok(o) => panic!("expected not-found, got {o:?}"),
            Err(e) => e,
        };
        assert!(
            matches!(err, SysError::NotFound(_)),
            "want NotFound, got {err:?}"
        );
        assert!(err.to_string().contains("src/missing.rs"));
        assert!(!err.to_string().contains("escape"));
        // A missing directory segment is also not found, and the message carries
        // the relative path only, never the absolute workspace path.
        let derr = match list_dir_ro(&root, Some("no/such/dir"), 10) {
            Ok(o) => panic!("expected not-found, got {o:?}"),
            Err(e) => e,
        };
        assert!(
            matches!(derr, SysError::NotFound(_)),
            "want NotFound, got {derr:?}"
        );
        assert!(
            !derr
                .to_string()
                .contains(root_dir.to_string_lossy().as_ref())
        );
        let gerr = match grep_search_ro(&root, "x", Some("src/missing.rs"), 10, 1024) {
            Ok(o) => panic!("expected not-found, got {o:?}"),
            Err(e) => e,
        };
        assert!(
            matches!(gerr, SysError::NotFound(_)),
            "want NotFound, got {gerr:?}"
        );
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[cfg(unix)]
    #[test]
    fn traversal_stays_escape_not_not_found() {
        let root_dir = temp_root();
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));
        // A `..` path escapes and must stay a traversal, never a not-found.
        assert!(matches!(
            read_file_ro(&root, "../outside.txt", None, None, 1024),
            Err(SysError::PathTraversal(_))
        ));
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_out_hides_whether_the_outside_file_exists() {
        // Security: a symlink that leaves the root refuses the read the same way
        // whether its target exists or not, so a not-found reply never reveals
        // whether an outside file exists.
        let present_dir = temp_root();
        let present = present_dir.join("present.txt");
        fs::write(&present, "x").unwrap_or_else(|e| panic!("write: {e}"));
        let missing = present_dir.join("missing.txt"); // never created

        let root_dir = temp_root();
        std::os::unix::fs::symlink(&present, root_dir.join("to_present.txt"))
            .unwrap_or_else(|e| panic!("symlink present: {e}"));
        std::os::unix::fs::symlink(&missing, root_dir.join("to_missing.txt"))
            .unwrap_or_else(|e| panic!("symlink missing: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));

        let e_present = match read_file_ro(&root, "to_present.txt", None, None, 1024) {
            Ok(o) => panic!("expected escape, got {o:?}"),
            Err(e) => e,
        };
        let e_missing = match read_file_ro(&root, "to_missing.txt", None, None, 1024) {
            Ok(o) => panic!("expected escape, got {o:?}"),
            Err(e) => e,
        };
        // Both are traversals, neither is NotFound; the outside file's existence
        // does not change the error kind.
        assert!(matches!(e_present, SysError::PathTraversal(_)));
        assert!(matches!(e_missing, SysError::PathTraversal(_)));
        let _ = fs::remove_dir_all(&root_dir);
        let _ = fs::remove_dir_all(&present_dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_in_read_and_walk() {
        let root_dir = temp_root();
        let outside = temp_root();
        let secret_file = outside.join("outside.txt");
        fs::write(&secret_file, "needle outside").unwrap_or_else(|e| panic!("write outside: {e}"));
        let link = root_dir.join("escape.txt");
        std::os::unix::fs::symlink(&secret_file, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));
        assert!(read_file_ro(&root, "escape.txt", None, None, 1024).is_err());
        assert!(list_dir_ro(&root, None, 10).unwrap_or_default().is_empty());
        assert!(glob_files_ro(&root, "*", 10).unwrap_or_default().is_empty());
        assert!(
            grep_search_ro(&root, "needle", None, 10, 1024)
                .unwrap_or_default()
                .matches
                .is_empty()
        );

        let dir_link = root_dir.join("sub");
        std::os::unix::fs::symlink(&outside, &dir_link)
            .unwrap_or_else(|e| panic!("symlink dir: {e}"));
        assert!(matches!(
            grep_search_ro(&root, "needle", Some("sub/outside.txt"), 10, 1024),
            Err(SysError::PathTraversal(_))
        ));

        let _ = fs::remove_dir_all(&root_dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn hardens_trailing_dots_extra_secrets_and_grep_glob_caps() {
        for bad in [
            ".env.",
            ".env ",
            ".git ",
            "id_rsa ",
            "certs/server.pem.",
            "prod.env",
            ".srx/.identity-admin.seed",
            ".docker/config.json",
            "id_ed25519_sk",
            "id_ecdsa_sk",
            ".git-credentials",
            "chat.db",
            "chat.db ",
            "auth.p8",
            "auth.p8.",
            "keys.jwk",
            "vault.kdb",
            "service-account.json",
            "...",
        ] {
            assert!(is_denied_ro_path(bad), "expected denied: {bad}");
        }

        let root_dir = temp_root();
        let long_line = format!("needle {}", "x".repeat(MAX_GREP_LINE_BYTES + 512));
        fs::write(root_dir.join("long.txt"), long_line)
            .unwrap_or_else(|e| panic!("write long.txt: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));

        let oversized_glob = "a".repeat(MAX_GLOB_PATTERN_BYTES + 1);
        assert!(glob_files_ro(&root, &oversized_glob, 10).is_err());

        let oversized_query = "q".repeat(MAX_GREP_QUERY_BYTES + 1);
        assert!(grep_search_ro(&root, &oversized_query, None, 10, 1024).is_err());
        assert!(grep_search_ro(&root, "a\0b", None, 10, 1024).is_err());

        let hits = grep_search_ro(&root, "needle", Some("long.txt"), 10, 64 * 1024)
            .unwrap_or_else(|e| panic!("grep long: {e}"));
        assert_eq!(hits.matches.len(), 1);
        assert!(hits.matches[0].line.len() <= MAX_GREP_LINE_BYTES);

        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn a_large_node_modules_does_not_hide_project_files() {
        let root_dir = temp_root();
        let deps = root_dir.join("node_modules");
        for i in 0..=MAX_RO_WALK_DIRS {
            fs::create_dir_all(deps.join(format!("p{i}")))
                .unwrap_or_else(|e| panic!("mkdir dep: {e}"));
        }
        fs::write(deps.join("index.js"), "needle dep\n").unwrap_or_else(|e| panic!("dep: {e}"));
        fs::create_dir_all(root_dir.join("src/ui")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        fs::write(root_dir.join("src/ui/app.js"), "needle app\n")
            .unwrap_or_else(|e| panic!("write app.js: {e}"));

        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));
        let grep = |path| -> Vec<String> {
            grep_search_ro(&root, "needle", path, 10, 1024)
                .unwrap_or_else(|e| panic!("grep_search_ro: {e}"))
                .matches
                .into_iter()
                .map(|m| m.rel_path)
                .collect()
        };
        // The walk still includes the dependencies, after the files of the project.
        assert_eq!(grep(None), ["node_modules/index.js", "src/ui/app.js"]);
        assert_eq!(grep(Some("node_modules")), ["node_modules/index.js"]);
        assert_eq!(
            glob_files_ro(&root, "src/**/*.js", 10)
                .unwrap_or_else(|e| panic!("glob_files_ro: {e}")),
            ["src/ui/app.js"]
        );

        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn list_dir_ro_sorts_deterministically_before_truncating() {
        let root_dir = temp_root();
        let mut names = vec!["z_last.txt".to_owned(), "m_mid.txt".to_owned()];
        for i in (0..=20).rev() {
            names.push(format!("f{i:02}.txt"));
        }
        names.push("a_first.txt".to_owned());
        for name in &names {
            fs::write(root_dir.join(name), "ok").unwrap_or_else(|e| panic!("write {name}: {e}"));
        }
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open root: {e}"));
        let listed = list_dir_ro(&root, None, 4).unwrap_or_else(|e| panic!("list_dir_ro: {e}"));
        assert_eq!(
            listed,
            vec![
                "a_first.txt".to_owned(),
                "f00.txt".to_owned(),
                "f01.txt".to_owned(),
                "f02.txt".to_owned(),
            ]
        );
        let _ = fs::remove_dir_all(&root_dir);
    }
    #[test]
    fn read_file_ro_drops_the_partial_last_line_on_a_byte_cut() {
        let root_dir = temp_root();
        let mut content = String::from("alpha\nbeta\n");
        content.push_str(&"z".repeat(200));
        fs::write(root_dir.join("cut.txt"), &content).unwrap_or_else(|e| panic!("write: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        let out =
            read_file_ro(&root, "cut.txt", None, None, 20).unwrap_or_else(|e| panic!("ro: {e}"));
        assert!(out.truncated, "expected a truncated read");
        assert!(
            !out.content.contains('z'),
            "partial last line not dropped: {:?}",
            out.content
        );
        assert_eq!(out.content, "alpha\nbeta\n");
        assert_eq!(out.total_lines, 2);
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn read_file_ro_keeps_and_flags_a_lone_cut_line() {
        let root_dir = temp_root();
        // One line, no newline, longer than the cap, with a multibyte char near
        // the cut so the char-boundary backstep is exercised.
        let mut content = "é".repeat(40);
        content.push_str(&"a".repeat(200));
        fs::write(root_dir.join("min.js"), &content).unwrap_or_else(|e| panic!("write: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        let out =
            read_file_ro(&root, "min.js", None, None, 25).unwrap_or_else(|e| panic!("ro: {e}"));
        assert!(out.truncated, "expected a truncated read");
        assert!(out.last_line_cut, "lone cut line must be flagged");
        assert_eq!(out.total_lines, 1, "the lone line must be kept");
        assert!(!out.content.is_empty(), "content must not be empty");
        assert!(
            !out.content.contains('\u{fffd}'),
            "read must cut at a char boundary: {:?}",
            out.content
        );
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn read_file_ro_keeps_lines_after_a_non_utf8_byte_on_a_byte_cut() {
        let root_dir = temp_root();
        // Latin-1 text: the byte 0xE9 is not valid UTF-8 and is not at the cut.
        let mut content = b"caf\xe9\n".to_vec();
        content.extend_from_slice("line\n".repeat(20).as_bytes());
        fs::write(root_dir.join("latin1.txt"), &content).unwrap_or_else(|e| panic!("write: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        let out =
            read_file_ro(&root, "latin1.txt", None, None, 50).unwrap_or_else(|e| panic!("ro: {e}"));
        assert!(out.truncated);
        assert_eq!(out.total_lines, 10);
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn grep_search_ro_counts_utf16_files_as_skipped() {
        let root_dir = temp_root();
        fs::write(root_dir.join("plain.txt"), "alpha\nneedle here\n")
            .unwrap_or_else(|e| panic!("write plain: {e}"));
        let mut wide = vec![0xFFu8, 0xFE];
        for u in "needle in utf16\n".encode_utf16() {
            wide.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(root_dir.join("wide.txt"), &wide).unwrap_or_else(|e| panic!("write utf16: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        let found = grep_search_ro(&root, "needle", None, 100, HARD_MAX_RO_READ_BYTES)
            .unwrap_or_else(|e| panic!("grep: {e}"));
        // The plain UTF-8 file still matches.
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].rel_path, "plain.txt");
        // The UTF-16 file holds the needle but is not valid UTF-8, so the walk
        // skips it. The count tells the caller the empty part is a limit.
        assert_eq!(found.skipped_utf16, 1);
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn grep_search_ro_does_not_flag_utf8_cut_at_cap_as_lossy() {
        let root_dir = temp_root();
        // Valid ASCII up to one byte before the 1 MiB read cap, then a 2-byte
        // character straddling the cap, then more text past it.
        let cap = HARD_MAX_RO_READ_BYTES as usize;
        let mut body = vec![b'a'; cap - 1];
        body.extend_from_slice(&[0xC3, 0xA9]); // 'é'; its first byte sits at the cap
        body.extend_from_slice(b" TAILWORD\n");
        fs::write(root_dir.join("big.txt"), &body).unwrap_or_else(|e| panic!("write: {e}"));
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        let found = grep_search_ro(&root, "ZZZZNOPE", None, 1, HARD_MAX_RO_READ_BYTES)
            .unwrap_or_else(|e| panic!("grep: {e}"));
        assert_eq!(
            found.truncated_large, 1,
            "the over-cap file must be flagged large"
        );
        assert_eq!(
            found.lossy_non_utf8, 0,
            "a UTF-8 character cut at the cap is not a non-UTF-8 file"
        );
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn collect_regular_files_caps_only_when_a_file_remains() {
        let root_dir = temp_root();
        for i in 0..3 {
            fs::write(root_dir.join(format!("f{i}.txt")), "x")
                .unwrap_or_else(|e| panic!("write: {e}"));
        }
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        // Exactly the limit: nothing remained, so not capped.
        let (files, caps) =
            collect_regular_files(&root, root.as_path(), "", DEFAULT_RO_MAX_WALK_DEPTH, 3)
                .unwrap_or_else(|e| panic!("walk: {e}"));
        assert_eq!(files.len(), 3);
        assert!(
            !caps.files_capped,
            "exactly the limit with nothing left must not flag files_capped"
        );
        // One below the count present: a file remained, so capped.
        let (files2, caps2) =
            collect_regular_files(&root, root.as_path(), "", DEFAULT_RO_MAX_WALK_DEPTH, 2)
                .unwrap_or_else(|e| panic!("walk: {e}"));
        assert_eq!(files2.len(), 2);
        assert!(
            caps2.files_capped,
            "a remaining file must flag files_capped"
        );
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn a_walk_cut_only_in_a_dependency_directory_is_not_reported() {
        let root_dir = temp_root();
        let deps = root_dir.join("node_modules");
        fs::create_dir_all(deps.join("inner")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::write(root_dir.join("app.js"), "x").unwrap_or_else(|e| panic!("write: {e}"));
        for i in 0..5 {
            fs::write(deps.join(format!("inner/d{i}.js")), "x")
                .unwrap_or_else(|e| panic!("write: {e}"));
        }
        let root = ConfinedDir::open(&root_dir).unwrap_or_else(|e| panic!("open: {e}"));
        // The project is searched completely, so a cut in node_modules gives no note.
        let (files, caps) =
            collect_regular_files(&root, root.as_path(), "", DEFAULT_RO_MAX_WALK_DEPTH, 3)
                .unwrap_or_else(|e| panic!("walk: {e}"));
        assert!(files.contains(&"app.js".to_owned()), "{files:?}");
        assert!(!caps.files_capped && !caps.dirs_capped && !caps.depth_capped);
        // A search of node_modules itself reports the cut.
        let (_, caps) =
            collect_regular_files(&root, &deps, "node_modules", DEFAULT_RO_MAX_WALK_DEPTH, 3)
                .unwrap_or_else(|e| panic!("walk: {e}"));
        assert!(caps.files_capped);
        let _ = fs::remove_dir_all(&root_dir);
    }
}
