//! Zed-compatible CLI open target and flag parsing (`FF-165`).
//!
//! Supports `srx [path[:line[:col]]]`, `--wait`, `--diff <LEFT> <RIGHT>` (repeatable),
//! `-a`/`--add`, `-n`/`--new`, stdin `-`, and validated `ssh://[user@]host[:port]/path` remote
//! URIs with typed shell-free `ssh_argv` and `srx-ui` launch arguments.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

/// Maximum UTF-8 bytes read from stdin when `-` is passed (`4 MiB`).
pub const MAX_OPEN_STDIN_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte length of a single CLI open target argument.
pub const MAX_OPEN_TARGET_BYTES: usize = 4_096;
/// Maximum positional targets accepted in one CLI invocation.
pub const MAX_OPEN_TARGETS: usize = 64;
/// Maximum `--diff` file pairs accepted in one CLI invocation.
pub const MAX_DIFF_PAIRS: usize = 16;
/// Maximum accepted 1-based line or column index.
pub const MAX_LINE_OR_COL: usize = 10_000_000;
/// Maximum byte length for an SSH username.
pub const MAX_SSH_USER_BYTES: usize = 64;
/// Maximum byte length for an SSH hostname.
pub const MAX_SSH_HOST_BYTES: usize = 253;

/// One validated CLI open target passed to `srx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpenTarget {
    LocalFile {
        path: String,
        line: Option<usize>,
        col: Option<usize>,
    },
    Stdin,
    SshRemote {
        user: Option<String>,
        host: String,
        port: Option<u16>,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        line: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        col: Option<usize>,
        ssh_argv: Vec<String>,
    },
}

/// Bounded summary of UTF-8 stdin content read via `-`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdinCapture {
    pub bytes: usize,
    pub lines: usize,
    pub sha256: String,
}

/// Optional UI flags forwarded into typed `srx-ui` launch arguments.
#[derive(Debug, Clone, Default)]
pub struct UiLaunchOptions {
    pub state_dir: Option<PathBuf>,
    pub theme: Option<String>,
    pub font_profile: Option<String>,
    pub cvd_safe: Option<bool>,
    pub add_dirs: Vec<PathBuf>,
}

/// Validated dispatch plan for Zed-style CLI open invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDispatchPlan {
    pub targets: Vec<OpenTarget>,
    pub wait: bool,
    pub add_to_window: bool,
    pub new_window: bool,
    pub diff_pair: Option<(OpenTarget, OpenTarget)>,
    pub diff_pairs: Vec<(OpenTarget, OpenTarget)>,
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn has_forbidden_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c == '\0' || c.is_control() || is_bidi_or_invisible(c))
}

fn has_shell_meta(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\'' | '"' | '\\'
            )
    })
}

fn has_uri_scheme(raw: &str) -> bool {
    let Some((scheme, _)) = raw.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn split_windows_drive(raw: &str) -> (&str, &str) {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        (&raw[..2], &raw[2..])
    } else {
        ("", raw)
    }
}

fn parse_positive_coord(raw: &str, label: &str) -> Result<usize, String> {
    let val = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid {label} number `{raw}`"))?;
    if val == 0 || val > MAX_LINE_OR_COL {
        return Err(format!(
            "invalid {label} number `{raw}`: value must be 1..={MAX_LINE_OR_COL}"
        ));
    }
    Ok(val)
}

fn split_optional_line_col(rest: &str) -> Result<(&str, Option<usize>, Option<usize>), String> {
    let Some(last_colon) = rest.rfind(':') else {
        return Ok((rest, None, None));
    };
    let last_seg = &rest[last_colon + 1..];
    if last_seg.is_empty() || !last_seg.bytes().all(|b| b.is_ascii_digit()) {
        return Ok((rest, None, None));
    }
    let before_last = &rest[..last_colon];
    if let Some(prev_colon) = before_last.rfind(':') {
        let mid_seg = &before_last[prev_colon + 1..];
        if !mid_seg.is_empty() && mid_seg.bytes().all(|b| b.is_ascii_digit()) {
            let path_body = &before_last[..prev_colon];
            if path_body.is_empty() {
                return Err("open target path before line and column cannot be empty".to_owned());
            }
            let ln = parse_positive_coord(mid_seg, "line")?;
            let cl = parse_positive_coord(last_seg, "column")?;
            return Ok((path_body, Some(ln), Some(cl)));
        }
    }
    if before_last.is_empty() {
        return Err("open target path before line number cannot be empty".to_owned());
    }
    let ln = parse_positive_coord(last_seg, "line")?;
    Ok((before_last, Some(ln), None))
}

fn validate_ssh_user(user: &str, raw: &str) -> Result<(), String> {
    if user.is_empty() || user.len() > MAX_SSH_USER_BYTES {
        return Err(format!(
            "invalid SSH username length in `{raw}` (must be 1..={MAX_SSH_USER_BYTES} bytes)"
        ));
    }
    if user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid SSH username in `{raw}`"));
    }
    Ok(())
}

fn validate_ssh_hostname(host: &str, raw: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > MAX_SSH_HOST_BYTES {
        return Err(format!(
            "invalid SSH host length in `{raw}` (must be 1..={MAX_SSH_HOST_BYTES} bytes)"
        ));
    }
    if host.starts_with('-') || host.starts_with('.') || host.ends_with('.') || host.contains("..")
    {
        return Err(format!("invalid SSH host `{host}` in `{raw}`"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid SSH host `{host}` in `{raw}`"));
        }
    }
    Ok(())
}

/// Builds a typed, shell-free `ssh` argument vector terminated with `--`.
pub fn build_ssh_argv(user: Option<&str>, host: &str, port: Option<u16>) -> Vec<String> {
    let mut argv = vec![
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
    ];
    if let Some(p) = port {
        argv.push("-p".to_owned());
        argv.push(p.to_string());
    }
    argv.push("--".to_owned());
    let dest = match user {
        Some(u) => format!("{u}@{host}"),
        None => host.to_owned(),
    };
    argv.push(dest);
    argv
}

fn parse_ssh_uri(raw: &str) -> Result<OpenTarget, String> {
    let rest = raw
        .strip_prefix("ssh://")
        .ok_or_else(|| "expected ssh:// prefix".to_owned())?;
    if rest.is_empty() || has_forbidden_chars(rest) || has_shell_meta(rest) {
        return Err(format!("invalid SSH URI `{raw}`"));
    }
    let (authority, raw_path) = match rest.split_once('/') {
        Some((auth, p)) => (auth, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(format!("SSH URI missing host: `{raw}`"));
    }
    let (user, host_port) = match authority.split_once('@') {
        Some((u, hp)) => {
            if hp.contains('@') {
                return Err(format!(
                    "SSH URI authority cannot contain multiple `@` symbols: `{raw}`"
                ));
            }
            if u.contains(':') {
                return Err("embedded SSH passwords in URIs are not allowed".to_owned());
            }
            validate_ssh_user(u, raw)?;
            (Some(u.to_owned()), hp)
        }
        None => (None, authority),
    };

    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("unclosed IPv6 host in `{raw}`"))?;
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host in `{raw}`"));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid SSH port in `{raw}`"))?;
            if p == 0 {
                return Err(format!("SSH port must be non-zero in `{raw}`"));
            }
            Some(p)
        } else {
            return Err(format!("invalid SSH host suffix in `{raw}`"));
        };
        (ipv6.to_owned(), port)
    } else {
        let (h, p_opt) = match host_port.rsplit_once(':') {
            Some((h, p_str)) => {
                let p = p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid SSH port in `{raw}`"))?;
                if p == 0 {
                    return Err(format!("SSH port must be non-zero in `{raw}`"));
                }
                (h, Some(p))
            }
            None => (host_port, None),
        };
        validate_ssh_hostname(h, raw)?;
        (h.to_owned(), p_opt)
    };

    if raw_path.contains('?') || raw_path.contains('#') {
        return Err(format!(
            "remote SSH path cannot contain `?` or `#`: `{raw}`"
        ));
    }
    let (clean_path, line, col) = split_optional_line_col(&raw_path)?;
    if clean_path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "remote SSH path cannot contain `..` traversal segments: `{raw}`"
        ));
    }
    let ssh_argv = build_ssh_argv(user.as_deref(), &host, port);

    Ok(OpenTarget::SshRemote {
        user,
        host,
        port,
        path: clean_path.to_owned(),
        line,
        col,
        ssh_argv,
    })
}

impl OpenTarget {
    /// Parses and validates one CLI open target (`-`, `ssh://...`, or `path[:line[:col]]`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > MAX_OPEN_TARGET_BYTES {
            return Err(format!(
                "open target length must be 1..={MAX_OPEN_TARGET_BYTES} bytes"
            ));
        }
        if has_forbidden_chars(raw) {
            return Err(
                "open target contains NUL, control, or Unicode BiDi/invisible characters"
                    .to_owned(),
            );
        }
        if raw == "-" {
            return Ok(Self::Stdin);
        }
        if raw.starts_with("ssh://") {
            return parse_ssh_uri(raw);
        }
        if has_uri_scheme(raw) {
            return Err(format!(
                "unsupported URI scheme in `{raw}`; use ssh://[user@]host[:port]/path"
            ));
        }
        if Path::new(raw).exists() {
            return Ok(Self::LocalFile {
                path: raw.to_owned(),
                line: None,
                col: None,
            });
        }
        let (drive, rest) = split_windows_drive(raw);
        if rest.is_empty() {
            return Err(format!("invalid local open target `{raw}`"));
        }
        let (path_body, line, col) = split_optional_line_col(rest)?;
        let path = format!("{drive}{path_body}");
        if path.is_empty() {
            return Err(format!("open target path is empty: `{raw}`"));
        }
        Ok(Self::LocalFile { path, line, col })
    }
}

/// Validates and builds an [`OpenDispatchPlan`] from CLI flags and positional targets.
pub fn build_open_dispatch_plan(
    raw_targets: &[String],
    wait: bool,
    add_to_window: bool,
    new_window: bool,
    diff_args: &[String],
) -> Result<OpenDispatchPlan, String> {
    if add_to_window && new_window {
        return Err("--add and --new cannot be combined".to_owned());
    }
    if raw_targets.len() > MAX_OPEN_TARGETS {
        return Err(format!(
            "target count exceeds maximum limit of {MAX_OPEN_TARGETS}"
        ));
    }
    if !diff_args.len().is_multiple_of(2) {
        return Err("--diff requires pairs of LEFT and RIGHT target paths".to_owned());
    }
    let diff_count = diff_args.len() / 2;
    if diff_count > MAX_DIFF_PAIRS {
        return Err(format!(
            "diff pair count exceeds maximum limit of {MAX_DIFF_PAIRS}"
        ));
    }

    let mut targets = Vec::with_capacity(raw_targets.len());
    let mut seen_stdin = false;
    for raw in raw_targets {
        let target = OpenTarget::parse(raw)?;
        if matches!(target, OpenTarget::Stdin) {
            if seen_stdin {
                return Err("stdin target `-` can appear only once".to_owned());
            }
            seen_stdin = true;
        }
        targets.push(target);
    }

    let mut diff_pairs = Vec::with_capacity(diff_count);
    for [left_raw, right_raw] in diff_args.as_chunks::<2>().0 {
        let left = OpenTarget::parse(left_raw)?;
        let right = OpenTarget::parse(right_raw)?;
        if !matches!(left, OpenTarget::LocalFile { .. })
            || !matches!(right, OpenTarget::LocalFile { .. })
        {
            return Err("--diff accepts local file paths only".to_owned());
        }
        diff_pairs.push((left, right));
    }
    let diff_pair = diff_pairs.first().cloned();

    Ok(OpenDispatchPlan {
        targets,
        wait,
        add_to_window,
        new_window,
        diff_pair,
        diff_pairs,
    })
}

/// Reads bounded UTF-8 stdin from an arbitrary reader and computes bytes, lines, and SHA-256.
pub fn read_bounded_stdin_from<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<StdinCapture, String> {
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("stdin exceeds {max_bytes} byte limit"));
    }
    if buf.contains(&0) {
        return Err("stdin cannot contain NUL bytes".to_owned());
    }
    let text = String::from_utf8(buf).map_err(|_| "stdin must be valid UTF-8 text".to_owned())?;
    let digest = Sha256::digest(text.as_bytes());
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256, "{byte:02x}");
    }
    Ok(StdinCapture {
        bytes: text.len(),
        lines: text.lines().count(),
        sha256,
    })
}

/// Reads bounded UTF-8 stdin bytes when `-` is requested in a non-TTY invocation.
pub fn read_bounded_stdin() -> Result<StdinCapture, String> {
    read_bounded_stdin_from(std::io::stdin().lock(), MAX_OPEN_STDIN_BYTES)
}

fn first_workspace_hint(plan: &OpenDispatchPlan, add_dirs: &[PathBuf]) -> Option<PathBuf> {
    for target in &plan.targets {
        if let OpenTarget::LocalFile { path, .. } = target {
            let p = Path::new(path);
            if p.is_dir() {
                return Some(p.to_path_buf());
            }
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                return Some(parent.to_path_buf());
            }
            return Some(PathBuf::from("."));
        }
    }
    if let Some((OpenTarget::LocalFile { path, .. }, _)) = plan.diff_pairs.first() {
        let p = Path::new(path);
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            return Some(parent.to_path_buf());
        }
        return Some(PathBuf::from("."));
    }
    add_dirs.first().cloned()
}

/// Builds typed, shell-free `srx-ui` launch arguments for an [`OpenDispatchPlan`].
pub fn build_ui_launch_argv(plan: &OpenDispatchPlan, opts: &UiLaunchOptions) -> Vec<String> {
    let mut argv = vec!["--window".to_owned()];
    if let Some(workspace) = first_workspace_hint(plan, &opts.add_dirs) {
        argv.push("--workspace".to_owned());
        argv.push(workspace.to_string_lossy().into_owned());
    }
    if let Some(ref state_dir) = opts.state_dir {
        argv.push("--state-dir".to_owned());
        argv.push(state_dir.to_string_lossy().into_owned());
    }
    if let Some(ref theme) = opts.theme {
        argv.push("--theme".to_owned());
        argv.push(theme.clone());
    }
    if let Some(ref font_profile) = opts.font_profile {
        argv.push("--font-profile".to_owned());
        argv.push(font_profile.clone());
    }
    if opts.cvd_safe == Some(true) {
        argv.push("--cvd-safe".to_owned());
    }
    argv
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_windows_drive_paths_with_optional_line_col() -> Result<(), String> {
        let plain = OpenTarget::parse(r"C:\repo\src\lib.rs")?;
        assert_eq!(
            plain,
            OpenTarget::LocalFile {
                path: r"C:\repo\src\lib.rs".to_owned(),
                line: None,
                col: None,
            }
        );

        let with_line = OpenTarget::parse(r"C:\repo\src\lib.rs:42")?;
        assert_eq!(
            with_line,
            OpenTarget::LocalFile {
                path: r"C:\repo\src\lib.rs".to_owned(),
                line: Some(42),
                col: None,
            }
        );

        let with_col = OpenTarget::parse(r"C:\repo\src\lib.rs:42:7")?;
        assert_eq!(
            with_col,
            OpenTarget::LocalFile {
                path: r"C:\repo\src\lib.rs".to_owned(),
                line: Some(42),
                col: Some(7),
            }
        );

        assert!(OpenTarget::parse("C:").is_err());
        assert!(OpenTarget::parse("src/main.rs:0").is_err());
        assert!(OpenTarget::parse("src/main.rs:10:0").is_err());
        assert!(OpenTarget::parse(":42").is_err());
        Ok(())
    }

    #[test]
    fn rejects_unsafe_uris_and_emits_typed_ssh_argv() -> Result<(), String> {
        let parsed = OpenTarget::parse("ssh://alice@dev.example.com:2222/srv/app/lib.rs:18:4")?;
        assert_eq!(
            parsed,
            OpenTarget::SshRemote {
                user: Some("alice".to_owned()),
                host: "dev.example.com".to_owned(),
                port: Some(2222),
                path: "/srv/app/lib.rs".to_owned(),
                line: Some(18),
                col: Some(4),
                ssh_argv: vec![
                    "-o".to_owned(),
                    "BatchMode=yes".to_owned(),
                    "-o".to_owned(),
                    "ClearAllForwardings=yes".to_owned(),
                    "-p".to_owned(),
                    "2222".to_owned(),
                    "--".to_owned(),
                    "alice@dev.example.com".to_owned(),
                ],
            }
        );

        let ipv6 = OpenTarget::parse("ssh://[2001:db8::1]:2200/workspace/main.rs")?;
        assert!(matches!(
            ipv6,
            OpenTarget::SshRemote {
                ref host,
                port: Some(2200),
                ..
            } if host == "2001:db8::1"
        ));

        for bad in [
            "ssh://-oProxyCommand=id@evil.example/repo",
            "ssh://user@-oProxyCommand=id/repo",
            "ssh://user:secret@dev.example.com/repo",
            "ssh://user@a@b/repo",
            "ssh://dev.example.com:0/repo",
            "ssh://dev.example.com/repo/../etc/passwd",
            "ssh://dev.example.com/repo?cmd=id",
            "ssh://dev.example.com/repo#frag",
            "ssh://dev.example.com/repo\u{200B}x",
            "ssh://[not-ipv6]/repo",
            "https://example.com/file.rs",
            "file:///etc/passwd",
        ] {
            assert!(OpenTarget::parse(bad).is_err(), "must reject `{bad}`");
        }
        Ok(())
    }

    #[test]
    fn reads_bounded_stdin_with_sha256_lines_and_nul_guard() -> Result<(), String> {
        let cap = read_bounded_stdin_from(Cursor::new(b"alpha\nbeta\n"), 64)?;
        assert_eq!(cap.bytes, 11);
        assert_eq!(cap.lines, 2);
        assert_eq!(cap.sha256.len(), 64);

        assert!(read_bounded_stdin_from(Cursor::new(b"0123456789"), 4).is_err());
        assert!(read_bounded_stdin_from(Cursor::new(b"bad\0byte"), 64).is_err());
        assert!(read_bounded_stdin_from(Cursor::new([0xff_u8, 0xfe]), 64).is_err());
        Ok(())
    }
}
