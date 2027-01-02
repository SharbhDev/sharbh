//! Clean-room inline Git gutter hunks, single-hunk/line staging patches, blame annotations,
//! commit draft validation, stash metadata, and hosting permalinks (`FF-161`).

use crate::VcsError;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Maximum lines per buffer processed by [`compute_gutter_hunks`].
pub const MAX_GUTTER_DIFF_LINES: usize = 8_192;
/// Maximum byte length for a normalized relative path in patches or permalinks.
pub const MAX_REL_PATH_BYTES: usize = 1_024;

/// Classification of one inline editor gutter diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GutterHunkKind {
    Added,
    Modified,
    Deleted,
}

/// One contiguous inline diff hunk between `base` and `working`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GutterDiffHunk {
    /// 1-based start line in `base` (`0` when inserting before line 1).
    pub old_start: usize,
    pub old_count: usize,
    /// 1-based start line in `working` (`0` when deleting at start).
    pub new_start: usize,
    pub new_count: usize,
    pub kind: GutterHunkKind,
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
}

/// Metadata for a Git stash entry displayed in the Git panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStashEntry {
    pub index: usize,
    pub branch: String,
    pub message: String,
    pub oid_hex: String,
}

/// One line-level Git blame annotation with optional AI-assistance marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineBlameAnnotation {
    pub line_1based: usize,
    pub oid_hex: String,
    pub author: String,
    pub summary: String,
    pub ai_assisted: bool,
}

/// Draft commit payload for the Git panel (defaults to SSH-signed commits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitDraft {
    pub subject: String,
    pub body: String,
    pub amend: bool,
    pub sign_ssh: bool,
}

impl Default for GitCommitDraft {
    fn default() -> Self {
        Self {
            subject: String::new(),
            body: String::new(),
            amend: false,
            sign_ssh: true,
        }
    }
}

impl GitCommitDraft {
    /// Validates subject/body bounds and rejects control or BiDi characters.
    pub fn validate(&self) -> Result<(), VcsError> {
        let subject = self.subject.trim();
        if subject.is_empty() || subject.len() > 256 {
            return Err(VcsError::Io(
                "commit subject must be 1..=256 bytes".to_owned(),
            ));
        }
        if has_bad_chars(subject, false) {
            return Err(VcsError::Io(
                "commit subject contains forbidden control or BiDi character".to_owned(),
            ));
        }
        if self.body.len() > 64 * 1024 || has_bad_chars(&self.body, true) {
            return Err(VcsError::Io(
                "commit body invalid or exceeds 64 KiB".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Supported Git hosting providers for canonical HTTPS permalinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostingProvider {
    GitHub,
    GitLab,
    Codeberg,
    Bitbucket,
    SourceHut,
}

impl HostingProvider {
    /// Detects provider conventions from a normalized lowercase host name.
    pub fn from_host(host: &str) -> Self {
        let lower = host.to_ascii_lowercase();
        if lower == "gitlab.com" || lower.contains("gitlab") {
            Self::GitLab
        } else if lower == "codeberg.org" || lower.contains("gitea") || lower.contains("forgejo") {
            Self::Codeberg
        } else if lower == "bitbucket.org" || lower.contains("bitbucket") {
            Self::Bitbucket
        } else if lower == "git.sr.ht" || lower.ends_with(".sr.ht") {
            Self::SourceHut
        } else {
            Self::GitHub
        }
    }
}

#[cfg(feature = "runtime")]
use srx_proto::is_invisible_format;

#[cfg(not(feature = "runtime"))]
const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn has_bad_chars(s: &str, allow_newlines: bool) -> bool {
    s.chars().any(|c| {
        is_invisible_format(c)
            || (c.is_control() && (!allow_newlines || !matches!(c, '\n' | '\r' | '\t')))
    })
}

fn validate_rel_path(rel_path: &str) -> Result<String, VcsError> {
    if rel_path.trim().is_empty()
        || rel_path.trim() != rel_path
        || rel_path.len() > MAX_REL_PATH_BYTES
    {
        return Err(VcsError::Io(
            "relative path must be 1..=1024 trimmed bytes".to_owned(),
        ));
    }
    if rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.starts_with('-')
        || rel_path.contains('\\')
        || rel_path
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ':' | '?' | '#' | '%'))
        || has_bad_chars(rel_path, false)
    {
        return Err(VcsError::Io(
            "relative path must be clean POSIX relative path".to_owned(),
        ));
    }
    for seg in rel_path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case(".git")
            || seg.ends_with('.')
        {
            return Err(VcsError::Io(format!(
                "invalid path segment in `{rel_path}`"
            )));
        }
    }
    Ok(rel_path.to_owned())
}

fn validate_hunk_payload(hunk: &GutterDiffHunk) -> Result<(), VcsError> {
    if hunk.old_count != hunk.old_lines.len() || hunk.new_count != hunk.new_lines.len() {
        return Err(VcsError::Io(
            "hunk line count does not match line vector length".to_owned(),
        ));
    }
    if hunk.old_lines.len() > MAX_GUTTER_DIFF_LINES || hunk.new_lines.len() > MAX_GUTTER_DIFF_LINES
    {
        return Err(VcsError::Io(
            "hunk line count exceeds MAX_GUTTER_DIFF_LINES".to_owned(),
        ));
    }
    if hunk.old_count > 0 && hunk.old_start == 0 {
        return Err(VcsError::Io(
            "invalid hunk old_start 0 for non-empty old_count".to_owned(),
        ));
    }
    if hunk.new_count > 0 && hunk.new_start == 0 {
        return Err(VcsError::Io(
            "invalid hunk new_start 0 for non-empty new_count".to_owned(),
        ));
    }
    if hunk.old_start.checked_add(hunk.old_count).is_none()
        || hunk.new_start.checked_add(hunk.new_count).is_none()
    {
        return Err(VcsError::Io("hunk line range overflows usize".to_owned()));
    }
    for line in hunk.old_lines.iter().chain(hunk.new_lines.iter()) {
        if line.contains('\n') || line.contains('\r') || line.contains('\0') {
            return Err(VcsError::Io(
                "hunk line contains forbidden newline or NUL byte".to_owned(),
            ));
        }
    }
    Ok(())
}

fn split_lines(text: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = text.lines().collect();
    if lines.len() > MAX_GUTTER_DIFF_LINES {
        lines.truncate(MAX_GUTTER_DIFF_LINES);
    }
    lines
}

/// Computes deterministic contiguous [`GutterDiffHunk`]s between `base` and `working`.
pub fn compute_gutter_hunks(base: &str, working: &str) -> Vec<GutterDiffHunk> {
    let a = split_lines(base);
    let b = split_lines(working);
    if a == b {
        return Vec::new();
    }

    // Trim shared prefix and suffix for O(n) fast path on typical edits.
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (a.len() - prefix)
        && suffix < (b.len() - prefix)
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let n = a_mid.len();
    let m = b_mid.len();

    // Use bounded LCS table for accurate multi-hunk grouping on reasonable mid slices.
    if n.saturating_mul(m) > 250_000 {
        let kind = if n == 0 {
            GutterHunkKind::Added
        } else if m == 0 {
            GutterHunkKind::Deleted
        } else {
            GutterHunkKind::Modified
        };
        return vec![GutterDiffHunk {
            old_start: if n == 0 { prefix } else { prefix + 1 },
            old_count: n,
            new_start: if m == 0 { prefix } else { prefix + 1 },
            new_count: m,
            kind,
            old_lines: a_mid.iter().map(|s| (*s).to_owned()).collect(),
            new_lines: b_mid.iter().map(|s| (*s).to_owned()).collect(),
        }];
    }

    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a_mid[i] == b_mid[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut hunks = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < n || j < m {
        if i < n && j < m && a_mid[i] == b_mid[j] {
            i += 1;
            j += 1;
            continue;
        }
        let h_i = i;
        let h_j = j;
        while (i < n || j < m) && !(i < n && j < m && a_mid[i] == b_mid[j]) {
            if i < n && (j == m || dp[i + 1][j] >= dp[i][j + 1]) {
                i += 1;
            } else if j < m {
                j += 1;
            }
        }
        let old_count = i - h_i;
        let new_count = j - h_j;
        let kind = if old_count == 0 {
            GutterHunkKind::Added
        } else if new_count == 0 {
            GutterHunkKind::Deleted
        } else {
            GutterHunkKind::Modified
        };
        hunks.push(GutterDiffHunk {
            old_start: if old_count == 0 {
                prefix + h_i
            } else {
                prefix + h_i + 1
            },
            old_count,
            new_start: if new_count == 0 {
                prefix + h_j
            } else {
                prefix + h_j + 1
            },
            new_count,
            kind,
            old_lines: a_mid[h_i..i].iter().map(|s| (*s).to_owned()).collect(),
            new_lines: b_mid[h_j..j].iter().map(|s| (*s).to_owned()).collect(),
        });
    }
    hunks
}

/// Builds a unified patch suitable for `git apply --cached` staging a single hunk.
pub fn build_hunk_stage_patch(rel_path: &str, hunk: &GutterDiffHunk) -> Result<String, VcsError> {
    let clean = validate_rel_path(rel_path)?;
    validate_hunk_payload(hunk)?;
    if hunk.old_lines.is_empty() && hunk.new_lines.is_empty() {
        return Err(VcsError::Io("cannot build patch for empty hunk".to_owned()));
    }
    let mut patch = String::new();
    let _ = writeln!(patch, "diff --git a/{clean} b/{clean}");
    let _ = writeln!(patch, "--- a/{clean}");
    let _ = writeln!(patch, "+++ b/{clean}");
    let _ = writeln!(
        patch,
        "@@ -{},{} +{},{} @@",
        hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
    );
    for line in &hunk.old_lines {
        let _ = writeln!(patch, "-{line}");
    }
    for line in &hunk.new_lines {
        let _ = writeln!(patch, "+{line}");
    }
    Ok(patch)
}

/// Builds a unified patch staging only the selected 1-based working-tree lines inside `hunk`.
pub fn build_line_stage_patch(
    rel_path: &str,
    hunk: &GutterDiffHunk,
    selected_new_lines: &[usize],
) -> Result<String, VcsError> {
    let clean = validate_rel_path(rel_path)?;
    validate_hunk_payload(hunk)?;
    let mut kept_new = Vec::new();
    for (offset, line) in hunk.new_lines.iter().enumerate() {
        let line_no = hunk.new_start.saturating_add(offset);
        if selected_new_lines.contains(&line_no) {
            kept_new.push(line.clone());
        }
    }
    if kept_new.is_empty() && hunk.old_lines.is_empty() {
        return Err(VcsError::Io(
            "no changed lines selected inside hunk".to_owned(),
        ));
    }
    let new_count = kept_new.len();
    let new_start = if new_count == 0 {
        hunk.new_start.saturating_sub(1)
    } else {
        hunk.new_start
    };
    let mut patch = String::new();
    let _ = writeln!(patch, "diff --git a/{clean} b/{clean}");
    let _ = writeln!(patch, "--- a/{clean}");
    let _ = writeln!(patch, "+++ b/{clean}");
    let _ = writeln!(
        patch,
        "@@ -{},{} +{},{} @@",
        hunk.old_start, hunk.old_count, new_start, new_count
    );
    for line in &hunk.old_lines {
        let _ = writeln!(patch, "-{line}");
    }
    for line in &kept_new {
        let _ = writeln!(patch, "+{line}");
    }
    Ok(patch)
}

/// Reverts a single [`GutterDiffHunk`] inside `working` back to its `old_lines`.
pub fn revert_hunk_in_text(working: &str, hunk: &GutterDiffHunk) -> Result<String, VcsError> {
    validate_hunk_payload(hunk)?;
    if hunk.new_count > 0 && hunk.new_start == 0 {
        return Err(VcsError::Io(
            "invalid hunk new_start 0 for non-empty new_count".to_owned(),
        ));
    }
    let trailing_nl = working.ends_with('\n');
    let mut lines: Vec<String> = working.lines().map(str::to_owned).collect();
    let start_idx = if hunk.new_count == 0 {
        hunk.new_start.min(lines.len())
    } else {
        hunk.new_start.saturating_sub(1)
    };
    let end_idx = start_idx.saturating_add(hunk.new_count);
    if end_idx > lines.len() {
        return Err(VcsError::Io(
            "hunk range exceeds working buffer line count".to_owned(),
        ));
    }
    if lines[start_idx..end_idx] != *hunk.new_lines.as_slice() {
        return Err(VcsError::Io(
            "working buffer lines do not match hunk new_lines".to_owned(),
        ));
    }
    lines.splice(start_idx..end_idx, hunk.old_lines.clone());
    let mut out = lines.join("\n");
    if trailing_nl && !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

fn validate_rev(rev: &str) -> Result<&str, VcsError> {
    if rev.trim().is_empty()
        || rev.len() > 128
        || rev.starts_with('-')
        || rev.starts_with('/')
        || rev.ends_with('/')
        || rev.starts_with('.')
        || rev.ends_with('.')
        || rev.ends_with(".lock")
        || rev.contains("..")
        || rev.contains("//")
        || has_bad_chars(rev, false)
        || !rev
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        || rev.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(VcsError::Io(format!("invalid revision `{rev}`")));
    }
    Ok(rev)
}

fn is_disallowed_remote_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_remote_ip(std::net::IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || segs[0..6] == [0, 0, 0, 0, 0, 0]
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

fn validate_strict_port(port: &str) -> Result<u16, VcsError> {
    if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VcsError::Io("invalid remote port".to_owned()));
    }
    port.parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| VcsError::Io("invalid remote port".to_owned()))
}

fn parse_remote_host_and_repo(remote_url: &str) -> Result<(String, String), VcsError> {
    let trimmed = remote_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2_048
        || trimmed.contains('\\')
        || trimmed.contains('%')
        || trimmed.chars().any(char::is_whitespace)
        || has_bad_chars(trimmed, false)
    {
        return Err(VcsError::Io("invalid remote URL".to_owned()));
    }
    let (host, raw_repo) = if let Some(rest) = trimmed.strip_prefix("https://") {
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| VcsError::Io("remote HTTPS URL missing repo path".to_owned()))?;
        if authority.contains('@') {
            return Err(VcsError::Io(
                "credentials/userinfo rejected in HTTPS remote URL".to_owned(),
            ));
        }
        (authority.to_owned(), path.to_owned())
    } else if let Some(rest) = trimmed.strip_prefix("ssh://") {
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| VcsError::Io("remote SSH URL missing repo path".to_owned()))?;
        let host_port = if let Some((userinfo, hp)) = authority.split_once('@') {
            if userinfo.is_empty()
                || hp.contains('@')
                || !userinfo
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(VcsError::Io("invalid SSH userinfo".to_owned()));
            }
            hp
        } else {
            authority
        };
        let host = if let Some((h, port)) = host_port.split_once(':') {
            if port.contains(':') {
                return Err(VcsError::Io("invalid remote port".to_owned()));
            }
            let _ = validate_strict_port(port)?;
            h
        } else {
            host_port
        };
        (host.to_owned(), path.to_owned())
    } else if let Some(rest) = trimmed.strip_prefix("git@") {
        let (host, path) = rest
            .split_once(':')
            .ok_or_else(|| VcsError::Io("SCP-style remote URL missing ':'".to_owned()))?;
        if host.contains('@') {
            return Err(VcsError::Io("invalid SCP-style remote host".to_owned()));
        }
        (host.to_owned(), path.to_owned())
    } else {
        return Err(VcsError::Io(
            "unsupported remote URL scheme (use https://, ssh://, or git@)".to_owned(),
        ));
    };

    let clean_host = host.trim().to_ascii_lowercase();
    if clean_host.is_empty()
        || clean_host.starts_with('-')
        || clean_host.contains(['/', ' ', '?', '#', '[', ']', '@', '%', '\\'])
        || has_bad_chars(&clean_host, false)
    {
        return Err(VcsError::Io("invalid remote host".to_owned()));
    }
    let bare_host = match clean_host.split_once(':') {
        Some((h, port)) => {
            if port.contains(':') {
                return Err(VcsError::Io("invalid remote port".to_owned()));
            }
            let _ = validate_strict_port(port)?;
            h
        }
        None => clean_host.as_str(),
    };
    if bare_host.is_empty()
        || bare_host.len() > 253
        || bare_host.starts_with('.')
        || bare_host.ends_with('.')
        || bare_host.contains("..")
        || !bare_host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        || bare_host
            .split('.')
            .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(VcsError::Io("invalid remote hostname".to_owned()));
    }
    if bare_host == "localhost" || bare_host.ends_with(".localhost") {
        return Err(VcsError::Io(
            "localhost remote host rejected for permalink".to_owned(),
        ));
    }
    if let Ok(ip) = bare_host.parse::<std::net::IpAddr>()
        && is_disallowed_remote_ip(ip)
    {
        return Err(VcsError::Io(
            "non-public IP remote host rejected for permalink".to_owned(),
        ));
    }

    let repo = raw_repo
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or_else(|| raw_repo.trim_matches('/'));
    if repo.is_empty()
        || repo.len() > 256
        || repo.contains("..")
        || repo.contains("//")
        || repo.contains(['\\', '%', '?', '#'])
        || repo.chars().any(char::is_whitespace)
        || !repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '/' | '-'))
        || repo
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('-'))
    {
        return Err(VcsError::Io("invalid repository path".to_owned()));
    }
    Ok((clean_host, repo.to_owned()))
}

/// Normalizes a Git remote URL and builds a canonical HTTPS permalink with line anchor.
pub fn build_hosting_permalink(
    remote_url: &str,
    rev: &str,
    rel_path: &str,
    line_range: Option<(usize, usize)>,
) -> Result<String, VcsError> {
    let (host, repo) = parse_remote_host_and_repo(remote_url)?;
    let rev = validate_rev(rev)?;
    let path = validate_rel_path(rel_path)?;
    let provider = HostingProvider::from_host(&host);

    let base = match provider {
        HostingProvider::GitHub => format!("https://{host}/{repo}/blob/{rev}/{path}"),
        HostingProvider::GitLab => format!("https://{host}/{repo}/-/blob/{rev}/{path}"),
        HostingProvider::Codeberg => format!("https://{host}/{repo}/src/commit/{rev}/{path}"),
        HostingProvider::Bitbucket => format!("https://{host}/{repo}/src/{rev}/{path}"),
        HostingProvider::SourceHut => format!("https://{host}/{repo}/tree/{rev}/item/{path}"),
    };

    let anchor = match line_range {
        None => String::new(),
        Some((start, end)) => {
            let s = start.max(1);
            let e = end.max(s);
            match provider {
                HostingProvider::GitHub | HostingProvider::GitLab | HostingProvider::Codeberg => {
                    if s == e {
                        format!("#L{s}")
                    } else {
                        format!("#L{s}-L{e}")
                    }
                }
                HostingProvider::Bitbucket => {
                    if s == e {
                        format!("#lines-{s}")
                    } else {
                        format!("#lines-{s}:{e}")
                    }
                }
                HostingProvider::SourceHut => format!("#L{s}"),
            }
        }
    };

    Ok(format!("{base}{anchor}"))
}

/// Changed file entry consumed by [`group_hunks_deterministically`] (`0` LLM tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedFileHunks {
    pub rel_path: String,
    pub hunk_ids: Vec<String>,
    pub symbol_keys: Vec<String>,
}

/// Computes a formatting-invariant symbol fingerprint:
/// `BLAKE3(normalized_ast_kind || '\0' || normalized_name || '\0' || canonical_rel_path)`.
pub fn compute_symbol_fingerprint(
    ast_kind: &str,
    name: &str,
    rel_path: &str,
) -> Result<[u8; 32], VcsError> {
    let canonical_path = validate_rel_path(rel_path)?;
    let norm_kind: String = ast_kind
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let norm_name: String = name.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if norm_kind.is_empty() || norm_name.is_empty() {
        return Err(VcsError::Io(
            "symbol ast_kind and name must be non-empty after whitespace normalization".to_owned(),
        ));
    }
    let mut h = blake3::Hasher::new();
    h.update(norm_kind.as_bytes());
    h.update(&[0]);
    h.update(norm_name.as_bytes());
    h.update(&[0]);
    h.update(canonical_path.as_bytes());
    Ok(*h.finalize().as_bytes())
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
        let rel = validate_rel_path(&ch.rel_path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_remote_rejects_bad_ssh_ports_userinfo_signed_ports_and_multicast() {
        assert_eq!(
            parse_remote_host_and_repo("ssh://git@github.com:22/org/repo.git").ok(),
            Some(("github.com".to_owned(), "org/repo".to_owned()))
        );
        for bad in [
            "ssh://git@github.com:0/org/repo",
            "ssh://git@github.com:+22/org/repo",
            "ssh://git@github.com:bad/org/repo",
            "ssh://@github.com/org/repo",
            "ssh://user:pass@github.com/org/repo",
            "ssh://a@b@github.com/org/repo",
            "https://github.com:+443/org/repo",
            "https://github.com:0443/org/repo",
            "https://224.0.0.1/org/repo",
            "https://239.255.255.250/org/repo",
        ] {
            assert!(
                parse_remote_host_and_repo(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn validate_hunk_payload_rejects_zero_start_and_overflow() {
        let zero_old = GutterDiffHunk {
            old_start: 0,
            old_count: 1,
            new_start: 1,
            new_count: 0,
            kind: GutterHunkKind::Deleted,
            old_lines: vec!["a".to_owned()],
            new_lines: vec![],
        };
        assert!(validate_hunk_payload(&zero_old).is_err());

        let zero_new = GutterDiffHunk {
            old_start: 1,
            old_count: 0,
            new_start: 0,
            new_count: 1,
            kind: GutterHunkKind::Added,
            old_lines: vec![],
            new_lines: vec!["a".to_owned()],
        };
        assert!(validate_hunk_payload(&zero_new).is_err());

        let overflow_old = GutterDiffHunk {
            old_start: usize::MAX,
            old_count: 1,
            new_start: 1,
            new_count: 0,
            kind: GutterHunkKind::Deleted,
            old_lines: vec!["a".to_owned()],
            new_lines: vec![],
        };
        assert!(validate_hunk_payload(&overflow_old).is_err());
    }
}
