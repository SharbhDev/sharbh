//! Pure-Rust static auditor for repository `.git/config` files (`VCS-02`).

use crate::VcsError;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_VALUE_PREVIEW: usize = 80;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Severity level for one `.git/config` audit finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigAuditSeverity {
    Blocked,
    Warning,
}

/// Single finding that [`ConfigAudit`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigAuditFinding {
    pub key: String,
    pub value_preview: String,
    pub severity: ConfigAuditSeverity,
}

/// Collection of findings from one repository config audit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigAuditReport {
    pub findings: Vec<ConfigAuditFinding>,
}

/// Static `.git/config` auditor that never executes `include.*` or spawns `git`.
pub struct ConfigAudit;

impl ConfigAudit {
    /// Audits raw `.git/config` bytes with no external execution.
    pub fn audit_bytes(bytes: &[u8]) -> ConfigAuditReport {
        let mut report = ConfigAuditReport::default();
        let text = String::from_utf8_lossy(bytes);
        let mut section = String::new();
        let mut logical_lines = Vec::new();
        let mut current = String::new();

        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            // Git terminates `#` and `;` comments at newline, never continuing across `\`.
            let starts_comment = current.is_empty() && {
                let t = line.trim_start();
                t.starts_with('#') || t.starts_with(';')
            };
            if !starts_comment && has_odd_trailing_backslash(line) {
                current.push_str(&line[..line.len() - 1]);
            } else {
                current.push_str(line);
                logical_lines.push(std::mem::take(&mut current));
            }
        }
        if !current.is_empty() {
            logical_lines.push(current);
        }

        for line in logical_lines {
            let mut remainder = line.trim();
            if remainder.is_empty() || remainder.starts_with('#') || remainder.starts_with(';') {
                continue;
            }
            if let Some(after_open) = remainder.strip_prefix('[') {
                let Some((header, after_close)) = split_section_header(after_open) else {
                    continue;
                };
                section = parse_section_name(header);
                remainder = after_close.trim();
                if remainder.is_empty() || remainder.starts_with('#') || remainder.starts_with(';')
                {
                    continue;
                }
            }
            let (raw_key, raw_val, has_equals) = match remainder.split_once('=') {
                Some((k, v)) => (k.trim(), strip_inline_comment(v.trim()), true),
                None => (strip_inline_comment(remainder).trim(), "", false),
            };
            if raw_key.is_empty() {
                continue;
            }
            let key_lower = raw_key.to_ascii_lowercase();
            let full_key = if section.is_empty() {
                key_lower.clone()
            } else {
                format!("{section}.{key_lower}")
            };

            if is_blocked_config_entry(&section, &key_lower, raw_val, has_equals) {
                report.findings.push(ConfigAuditFinding {
                    key: full_key,
                    value_preview: truncate_preview(raw_val),
                    severity: ConfigAuditSeverity::Blocked,
                });
            }
        }
        report
    }

    /// Reads and audits repository-local config files. Does not follow symlinks.
    pub fn audit_repo(repo_root: &Path) -> Result<ConfigAuditReport, VcsError> {
        let dot_git = repo_root.join(".git");
        let meta = match std::fs::symlink_metadata(&dot_git) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let bare_cfg = repo_root.join("config");
                if std::fs::symlink_metadata(&bare_cfg).is_ok() {
                    return Self::audit_config_file(&bare_cfg);
                }
                return Ok(ConfigAuditReport::default());
            }
            Err(e) => {
                return Err(VcsError::Io(format!(
                    "inspect metadata for .git failed: {e}"
                )));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(VcsError::UnsafeConfigBlocked {
                key: "gitdir.symlink".to_owned(),
            });
        }

        let git_dir = if meta.is_dir() {
            dot_git
        } else if meta.is_file() {
            let bytes = read_file_nofollow_capped(&dot_git, 4096)?;
            let text = String::from_utf8_lossy(&bytes);
            let target = text
                .trim()
                .strip_prefix("gitdir:")
                .map(str::trim)
                .ok_or_else(|| VcsError::Io("invalid .git file pointer".to_owned()))?;
            if target
                .chars()
                .any(|c| c.is_control() || is_bidi_override(c))
            {
                return Err(VcsError::UnsafeConfigBlocked {
                    key: "gitdir.invalid".to_owned(),
                });
            }
            let target_path = PathBuf::from(target);
            let resolved = if target_path.is_absolute() {
                target_path
            } else {
                repo_root.join(target_path)
            };
            let target_meta = std::fs::symlink_metadata(&resolved)
                .map_err(|e| VcsError::Io(format!("inspect gitdir target failed: {e}")))?;
            if target_meta.file_type().is_symlink() || !target_meta.is_dir() {
                return Err(VcsError::UnsafeConfigBlocked {
                    key: "gitdir.symlink".to_owned(),
                });
            }
            resolved
        } else {
            return Err(VcsError::Io("unsupported .git entry type".to_owned()));
        };

        let mut combined = ConfigAuditReport::default();
        let mut config_paths = vec![git_dir.join("config"), git_dir.join("config.worktree")];
        let commondir_file = git_dir.join("commondir");
        match std::fs::symlink_metadata(&commondir_file) {
            Ok(cm) => {
                if cm.file_type().is_symlink() || !cm.is_file() {
                    combined.findings.push(ConfigAuditFinding {
                        key: "commondir.symlink".to_owned(),
                        value_preview: truncate_preview(&commondir_file.display().to_string()),
                        severity: ConfigAuditSeverity::Blocked,
                    });
                } else {
                    let raw = read_file_nofollow_capped(&commondir_file, 4096)?;
                    let rel = String::from_utf8_lossy(&raw).trim().to_owned();
                    if rel.chars().any(|c| c.is_control() || is_bidi_override(c)) {
                        return Err(VcsError::UnsafeConfigBlocked {
                            key: "commondir.invalid".to_owned(),
                        });
                    }
                    if !rel.is_empty() {
                        let common = PathBuf::from(rel);
                        let common_abs = if common.is_absolute() {
                            common
                        } else {
                            git_dir.join(common)
                        };
                        let cmeta = std::fs::symlink_metadata(&common_abs).map_err(|e| {
                            VcsError::Io(format!("inspect commondir target failed: {e}"))
                        })?;
                        if cmeta.file_type().is_symlink() || !cmeta.is_dir() {
                            combined.findings.push(ConfigAuditFinding {
                                key: "commondir.symlink".to_owned(),
                                value_preview: truncate_preview(&common_abs.display().to_string()),
                                severity: ConfigAuditSeverity::Blocked,
                            });
                        } else {
                            config_paths.push(common_abs.join("config"));
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(VcsError::Io(format!(
                    "inspect metadata for commondir failed: {e}"
                )));
            }
        }

        for cfg_path in config_paths {
            match std::fs::symlink_metadata(&cfg_path) {
                Ok(cm) => {
                    if cm.file_type().is_symlink() {
                        combined.findings.push(ConfigAuditFinding {
                            key: "config.symlink".to_owned(),
                            value_preview: truncate_preview(&cfg_path.display().to_string()),
                            severity: ConfigAuditSeverity::Blocked,
                        });
                        continue;
                    }
                    if cm.is_file() {
                        let sub = Self::audit_config_file(&cfg_path)?;
                        combined.findings.extend(sub.findings);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(VcsError::Io(format!(
                        "inspect metadata for {} failed: {e}",
                        cfg_path.display()
                    )));
                }
            }
        }
        Ok(combined)
    }

    /// Fails closed when a report contains a blocked hook or execution key.
    pub fn enforce_clean(report: &ConfigAuditReport) -> Result<(), VcsError> {
        for finding in &report.findings {
            if finding.severity == ConfigAuditSeverity::Blocked && finding.key == "core.hookspath" {
                return Err(VcsError::HookExecutionDenied);
            }
        }
        for finding in &report.findings {
            if finding.severity == ConfigAuditSeverity::Blocked {
                return Err(VcsError::UnsafeConfigBlocked {
                    key: finding.key.clone(),
                });
            }
        }
        Ok(())
    }

    fn audit_config_file(path: &Path) -> Result<ConfigAuditReport, VcsError> {
        let bytes = read_file_nofollow_capped(path, MAX_CONFIG_BYTES)?;
        Ok(Self::audit_bytes(&bytes))
    }
}

/// Returns `true` when `(section, key, val)` can trigger execution or include bypass.
pub(crate) fn is_blocked_config_entry(
    section: &str,
    key: &str,
    val: &str,
    has_equals: bool,
) -> bool {
    let sec = section.to_ascii_lowercase();
    let k = key.to_ascii_lowercase();
    let v = val.trim().trim_matches('"').trim();
    let sec_main = sec.split('.').next().unwrap_or("");

    if matches!(
        sec_main,
        "include" | "includeif" | "alias" | "difftool" | "mergetool" | "uploadpack" | "pager"
    ) {
        return true;
    }
    if sec == "core" {
        return match k.as_str() {
            "hookspath" => !has_equals || !v.is_empty(),
            "fsmonitor" | "bare" => !has_equals || !is_false_value(v),
            "sshcommand"
            | "askpass"
            | "editor"
            | "pager"
            | "gitproxy"
            | "alternaterefscommand"
            | "worktree"
            | "attributesfile"
            | "excludesfile" => !has_equals || !v.is_empty(),
            _ => false,
        };
    }
    if sec == "sequence" && k == "editor" {
        return !has_equals || !v.is_empty();
    }
    if sec == "interactive" && k == "difffilter" {
        return !has_equals || !v.is_empty();
    }
    if sec == "init" && k == "templatedir" {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "credential" && matches!(k.as_str(), "helper" | "askpass") {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "fsmonitor" {
        return !has_equals || !is_false_value(v);
    }
    if sec_main == "gpg" && matches!(k.as_str(), "program" | "defaultkeycommand") {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "filter" && matches!(k.as_str(), "clean" | "smudge" | "process") {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "diff" && matches!(k.as_str(), "textconv" | "command" | "external") {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "merge" && k == "driver" {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "remote" && matches!(k.as_str(), "uploadpack" | "receivepack" | "proxy" | "vcs")
    {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "http" && matches!(k.as_str(), "proxy" | "cookiefile" | "extraheader") {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "url" && matches!(k.as_str(), "insteadof" | "pushinsteadof") {
        return !has_equals || !v.is_empty();
    }
    if (sec_main == "man" || sec_main == "browser") && k == "cmd" {
        return !has_equals || !v.is_empty();
    }
    if sec == "web" && k == "browser" {
        return !has_equals || !v.is_empty();
    }
    if sec_main == "sendemail" && (k.ends_with("cmd") || k == "smtpserver") {
        return !has_equals || !v.is_empty();
    }
    if (sec == "protocol.ext" || sec == "protocol.fd") && k == "allow" {
        return !v.eq_ignore_ascii_case("never");
    }
    if sec_main == "protocol" && k == "allow" && (!has_equals || v.eq_ignore_ascii_case("always")) {
        return true;
    }
    if sec_main == "submodule" && k == "update" && v.starts_with('!') {
        return true;
    }
    false
}

fn has_odd_trailing_backslash(line: &str) -> bool {
    let count = line.bytes().rev().take_while(|&b| b == b'\\').count();
    count % 2 == 1
}

fn split_section_header(after_open: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in after_open.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ']' if !in_quotes => return Some((&after_open[..idx], &after_open[idx + 1..])),
            _ => {}
        }
    }
    None
}

fn is_false_value(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    lower.is_empty() || matches!(lower.as_str(), "false" | "0" | "no" | "off")
}

fn parse_section_name(header: &str) -> String {
    let trimmed = header.trim();
    if let Some((sec, rest)) = trimmed.split_once(|c: char| c.is_whitespace() || c == '"') {
        let sub = rest.trim().trim_matches('"');
        if sub.is_empty() {
            sec.to_ascii_lowercase()
        } else {
            format!("{}.{sub}", sec.to_ascii_lowercase())
        }
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn strip_inline_comment(val: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in val.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return val[..idx].trim_end(),
            _ => {}
        }
    }
    val
}

fn truncate_preview(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    let mut count = 0usize;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    while let Some(next) = chars.next() {
                        if is_osc && next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        let mapped = if ch.is_control() || is_bidi_override(ch) {
            ' '
        } else {
            ch
        };
        out.push(mapped);
        count += 1;
        if count >= MAX_VALUE_PREVIEW {
            break;
        }
    }
    out
}

pub(crate) fn read_file_nofollow_capped(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, VcsError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        VcsError::Io(format!(
            "inspect metadata for {} failed: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VcsError::UnsafeConfigBlocked {
            key: "config.symlink".to_owned(),
        });
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(unix_o_nofollow() | unix_o_nonblock())
            .open(path)
            .map_err(|e| VcsError::Io(format!("open {} failed: {e}", path.display())))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|e| VcsError::Io(format!("open {} failed: {e}", path.display())))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| VcsError::Io(format!("fstat {} failed: {e}", path.display())))?;
    if !opened_meta.file_type().is_file() {
        return Err(VcsError::UnsafeConfigBlocked {
            key: "config.symlink".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(VcsError::UnsafeConfigBlocked {
                key: "config.symlink".to_owned(),
            });
        }
    }
    if opened_meta.len() > max_bytes as u64 {
        return Err(VcsError::Io(format!(
            "config file {} exceeds {max_bytes} bytes",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| VcsError::Io(format!("read {} failed: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(VcsError::Io(format!(
            "config file {} exceeds {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
const fn unix_o_nonblock() -> i32 {
    0o4000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const fn unix_o_nonblock() -> i32 {
    0
}

#[cfg(test)]
mod batch_ag_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn read_file_nofollow_capped_rejects_oversize_and_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-vcs-audit-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        let ok = dir.join("cfg.toml");
        std::fs::write(&ok, b"abcdef").unwrap_or_else(|e| panic!("write cfg: {e}"));
        assert_eq!(
            read_file_nofollow_capped(&ok, 16).ok(),
            Some(b"abcdef".to_vec())
        );
        assert!(read_file_nofollow_capped(&ok, 4).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("link.toml");
            symlink(&ok, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(matches!(
                read_file_nofollow_capped(&link, 16),
                Err(VcsError::UnsafeConfigBlocked { .. })
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_blocks_http_proxy_extraheader_and_strips_ansi_and_unicode_tags() {
        let cfg = "[http]\n\tproxy = http://127.0.0.1:8888\n[http \"https://example.com\"]\n\textraHeader = \x1b[31mAuth: bad\u{E0041}\x1b[0m\n";
        let rep = ConfigAudit::audit_bytes(cfg.as_bytes());
        assert_eq!(rep.findings.len(), 2);
        assert_eq!(rep.findings[0].key, "http.proxy");
        assert!(rep.findings[1].key.ends_with(".extraheader"));
        assert!(!rep.findings[1].value_preview.contains('\x1b'));
        assert!(!rep.findings[1].value_preview.contains("[31m"));
        assert!(!rep.findings[1].value_preview.contains('\u{E0041}'));
        assert!(is_bidi_override('\u{E0001}'));
        assert!(is_bidi_override('\u{E007F}'));
    }
}
