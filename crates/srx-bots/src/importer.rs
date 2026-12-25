//! Secret-scrubbing importers for OpenClaw, Hermes, and OpenBot (`FF-101`, `V-AGT-24`).

use crate::{
    BotError, is_invisible_format, read_regular_file_bounded, validate_no_symlink_ancestors,
};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Maximum directory recursion depth permitted during bot import.
pub const MAX_IMPORT_DEPTH: usize = 8;
/// Maximum number of directories visited during one bot import.
pub const MAX_IMPORT_DIRS: usize = 512;
/// Maximum number of refused entries recorded during one bot import.
pub const MAX_REFUSED_FILES: usize = 1_024;
/// Maximum number of files processed during one bot import.
pub const MAX_IMPORT_FILES: usize = 128;
/// Maximum byte size permitted for one imported file (`512 KiB`).
pub const MAX_IMPORT_FILE_BYTES: usize = 512 * 1024;
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

/// Supported upstream bot definition formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    OpenClaw,
    Hermes,
    OpenBot,
}

impl ImportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenClaw => "openclaw",
            Self::Hermes => "hermes",
            Self::OpenBot => "openbot",
        }
    }
}

/// Entry describing one artifact rejected during import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedImportFile {
    pub rel_path: String,
    pub reason: String,
}

/// Deterministic summary produced by [`import_bot_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportReport {
    pub format: ImportFormat,
    pub imported_files: Vec<String>,
    pub refused_files: Vec<RefusedImportFile>,
    pub secrets_scrubbed: u32,
}

fn is_forbidden_dir_segment(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        ".git" | ".srx" | ".ssh" | ".aws" | ".gnupg" | ".gemini" | ".kube" | ".docker" | ".azure"
    )
}

/// Validates a single import candidate path and contents against DB, key, and cookie rules.
pub fn validate_import_file(path: &Path, bytes: &[u8]) -> Result<(), BotError> {
    let display = path.to_string_lossy().into_owned();
    let lower_path = display.to_ascii_lowercase();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if display
        .chars()
        .any(|c| char::is_control(c) || is_invisible_format(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BotError::InvalidInput(format!(
            "unsafe import path '{display}'"
        )));
    }
    for comp in path.components() {
        let seg = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if is_forbidden_dir_segment(&seg) {
            return Err(BotError::ForbiddenImportArtifact {
                path: display,
                reason: format!("forbidden sensitive directory segment '{seg}'"),
            });
        }
    }

    if file_name == "chat.db"
        || file_name.starts_with("chat.db-")
        || lower_path.contains("library/messages/")
        || lower_path.contains("library\\messages\\")
    {
        return Err(BotError::ForbiddenChatDb(format!(
            "refused Messages database path '{display}'"
        )));
    }

    if bytes.starts_with(SQLITE_MAGIC) {
        return Err(BotError::ForbiddenImportArtifact {
            path: display,
            reason: "SQLite database magic header detected".to_owned(),
        });
    }

    if bytes.contains(&0) {
        return Err(BotError::ForbiddenImportArtifact {
            path: display,
            reason: "binary NUL byte detected in import artifact".to_owned(),
        });
    }

    const DB_EXTS: &[&str] = &[
        ".db",
        ".sqlite",
        ".sqlite3",
        ".sqlite-wal",
        ".sqlite-shm",
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".wal",
        ".shm",
        ".ldb",
        ".mdb",
    ];
    if DB_EXTS.iter().any(|ext| file_name.ends_with(ext)) {
        return Err(BotError::ForbiddenImportArtifact {
            path: display,
            reason: "database files are refused during import".to_owned(),
        });
    }

    const KEY_AND_CRED_EXTS: &[&str] = &[
        ".pem",
        ".key",
        ".p8",
        ".jwk",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".ppk",
        ".cookie",
        ".cookies",
    ];
    if KEY_AND_CRED_EXTS.iter().any(|ext| file_name.ends_with(ext)) {
        return Err(BotError::ForbiddenImportArtifact {
            path: display,
            reason: "private key or cookie archive refused".to_owned(),
        });
    }

    const FORBIDDEN_NAMES: &[&str] = &[
        "id_rsa",
        "id_ed25519",
        "id_ed25519_sk",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "cookies",
        "cookies.sqlite",
        ".env",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".git-credentials",
        ".my.cnf",
        ".vault-token",
        ".htpasswd",
        ".pip.conf",
        ".mcp.json",
        "credentials",
        "credentials.json",
        "auth.json",
        "token.json",
        "login data",
        "web data",
        "key4.db",
        "logins.json",
        "local state",
        ".netrc",
        "_netrc",
        "netrc",
        "master.key",
        "terraform.tfstate",
        "shadow",
        "secrets",
    ];
    if FORBIDDEN_NAMES.contains(&file_name.as_str())
        || file_name.starts_with(".env.")
        || file_name.starts_with("secrets.")
    {
        return Err(BotError::ForbiddenImportArtifact {
            path: display,
            reason: "credential, private key, or cookie store refused".to_owned(),
        });
    }

    if bytes
        .windows(b"-----BEGIN ".len())
        .any(|w| w.eq_ignore_ascii_case(b"-----BEGIN "))
    {
        return Err(BotError::ForbiddenImportArtifact {
            path: display,
            reason: "PEM private key header detected".to_owned(),
        });
    }

    Ok(())
}

/// Scrubs secrets using `SecretMatcher` plus linear bot-token and assignment scrubbers.
pub fn scrub_bot_secrets(input: &str, matcher: &LinearSecretMatcher) -> (String, u32) {
    let stripped: String = input
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    let (stage1, mut count) = matcher.redact(&stripped);
    let (stage2, c2) = redact_telegram_bot_tokens(&stage1);
    count = count.saturating_add(c2);
    let (stage3, c3) = redact_bearer_tokens(&stage2);
    count = count.saturating_add(c3);
    let (stage4, c4) = redact_secret_assignments(&stage3);
    count = count.saturating_add(c4);
    (stage4, count)
}

fn redact_telegram_bot_tokens(input: &str) -> (String, u32) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut count = 0u32;

    while cursor < bytes.len() {
        let Some(rel) = bytes[cursor..]
            .windows(3)
            .position(|w| w.eq_ignore_ascii_case(b"bot"))
        else {
            out.push_str(&input[cursor..]);
            break;
        };
        let abs = cursor + rel;
        let prev_ok =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let mut p = abs + 3;
        let digits_start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        let digit_len = p - digits_start;
        if prev_ok && digit_len >= 6 && p < bytes.len() && bytes[p] == b':' {
            let tok_start = p + 1;
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && (bytes[tok_end].is_ascii_alphanumeric() || matches!(bytes[tok_end], b'_' | b'-'))
            {
                tok_end += 1;
            }
            if tok_end - tok_start >= 16 {
                out.push_str(&input[cursor..abs]);
                out.push_str("[REDACTED:SRX]");
                cursor = tok_end;
                count = count.saturating_add(1);
                continue;
            }
        }
        out.push_str(&input[cursor..abs + 3]);
        cursor = abs + 3;
    }
    (out, count)
}

fn redact_bearer_tokens(input: &str) -> (String, u32) {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut count = 0u32;
    let bytes = input.as_bytes();

    while cursor < bytes.len() {
        let rest = &input[cursor..];
        let found = rest
            .as_bytes()
            .windows(6)
            .position(|w| w.eq_ignore_ascii_case(b"bearer"));
        let Some(rel) = found else {
            out.push_str(rest);
            break;
        };
        let abs = cursor + rel;
        let prev_ok =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let mut tok_start = abs + 6;
        let mut saw_ws = false;
        while tok_start < bytes.len() && matches!(bytes[tok_start], b' ' | b'\t') {
            saw_ws = true;
            tok_start += 1;
        }
        if !prev_ok || !saw_ws {
            out.push_str(&input[cursor..abs + 6]);
            cursor = abs + 6;
            continue;
        }
        let mut tok_end = tok_start;
        while tok_end < bytes.len()
            && (bytes[tok_end].is_ascii_alphanumeric()
                || matches!(bytes[tok_end], b'_' | b'-' | b'.' | b'+' | b'/' | b'='))
        {
            tok_end += 1;
        }
        out.push_str(&input[cursor..tok_start]);
        if tok_end - tok_start >= 8 {
            out.push_str("[REDACTED:SRX]");
            count = count.saturating_add(1);
            cursor = tok_end;
        } else {
            cursor = tok_start;
        }
    }
    (out, count)
}

fn is_secret_assignment_key(norm_key: &str) -> bool {
    const KEYS: &[&str] = &[
        "api_key",
        "apikey",
        "bot_token",
        "auth_token",
        "session_token",
        "access_token",
        "refresh_token",
        "webhook_secret",
        "signing_secret",
        "client_secret",
        "client_key",
        "private_key",
        "signing_key",
        "password",
        "passwd",
        "bearer_token",
        "cookie",
        "authorization",
        "secret",
        "token",
    ];
    const SUFFIXES: &[&str] = &[
        "_api_key",
        "_apikey",
        "_bot_token",
        "_auth_token",
        "_session_token",
        "_access_token",
        "_refresh_token",
        "_webhook_secret",
        "_signing_secret",
        "_client_secret",
        "_private_key",
        "_signing_key",
        "_password",
        "_passwd",
        "_bearer_token",
        "_secret_access_key",
    ];
    KEYS.contains(&norm_key) || SUFFIXES.iter().any(|s| norm_key.ends_with(s))
}

fn redact_secret_assignments(input: &str) -> (String, u32) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0u32;

    for (line_idx, line) in input.split_inclusive('\n').enumerate() {
        let _ = line_idx;
        let has_nl = line.ends_with('\n');
        let body = if has_nl {
            &line[..line.len() - 1]
        } else {
            line
        };
        let first_sep = match (body.find('='), body.find(':')) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(sep_idx) = first_sep {
            let lhs = &body[..sep_idx];
            let sep = &body[sep_idx..sep_idx + 1];
            let rhs = &body[sep_idx + 1..];
            let trimmed_lhs = lhs.trim();
            let without_export = if trimmed_lhs
                .as_bytes()
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"export "))
            {
                trimmed_lhs[7..].trim()
            } else {
                trimmed_lhs
            };
            let norm_key = without_export
                .trim_matches(|c| c == '"' || c == '\'')
                .to_ascii_lowercase()
                .replace('-', "_");
            let trimmed_rhs = rhs.trim();
            let clean_val = trimmed_rhs.trim_matches(|c| c == '"' || c == '\'' || c == ',');
            if is_secret_assignment_key(&norm_key)
                && !clean_val.is_empty()
                && !clean_val.contains("[REDACTED:SRX]")
                && !clean_val.starts_with('$')
                && !clean_val.starts_with("keychain:")
                && clean_val.len() >= 8
            {
                out.push_str(lhs);
                out.push_str(sep);
                out.push_str(" \"[REDACTED:SRX]\"");
                if trimmed_rhs.ends_with(',') {
                    out.push(',');
                }
                if has_nl {
                    out.push('\n');
                }
                count = count.saturating_add(1);
                continue;
            }
        }
        out.push_str(line);
    }
    (out, count)
}

fn validate_safe_dir(dir: &Path, must_exist: bool) -> Result<(), BotError> {
    validate_no_symlink_ancestors(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(BotError::InvalidInput(format!(
                    "path '{}' must be a real non-symlink directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(_) if !must_exist => Ok(()),
        Err(e) => Err(BotError::Io(format!("stat {}: {e}", dir.display()))),
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), BotError> {
    validate_no_symlink_ancestors(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| BotError::Io(format!("mkdir {}: {e}", parent.display())))?;
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| BotError::Io(format!("stat {}: {e}", parent.display())))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(BotError::InvalidInput(format!(
                "destination parent '{}' must be a regular non-symlink directory",
                parent.display()
            )));
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(BotError::InvalidInput(format!(
                    "destination '{}' must be a regular non-symlink file",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(BotError::Io(format!("stat {}: {e}", path.display()))),
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::UNIX_O_NOFOLLOW | crate::UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| BotError::Io(format!("open {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| BotError::Io(format!("stat {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(BotError::InvalidInput(format!(
            "destination '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| BotError::Io(format!("chmod {}: {e}", path.display())))?;
        }
    }
    file.write_all(contents)
        .map_err(|e| BotError::Io(format!("write {}: {e}", path.display())))?;
    Ok(())
}

/// Imports an OpenClaw, Hermes, or OpenBot directory with strict refusals and secret scrubbing.
pub fn import_bot_dir(
    format: ImportFormat,
    src_dir: &Path,
    dest_dir: &Path,
    matcher: &LinearSecretMatcher,
) -> Result<ImportReport, BotError> {
    validate_safe_dir(src_dir, true)?;
    validate_safe_dir(dest_dir, false)?;
    fs::create_dir_all(dest_dir)
        .map_err(|e| BotError::Io(format!("mkdir {}: {e}", dest_dir.display())))?;
    let canon_src = fs::canonicalize(src_dir)
        .map_err(|e| BotError::Io(format!("canonicalize {}: {e}", src_dir.display())))?;
    let canon_dest = fs::canonicalize(dest_dir)
        .map_err(|e| BotError::Io(format!("canonicalize {}: {e}", dest_dir.display())))?;
    if canon_dest.starts_with(&canon_src) || canon_src.starts_with(&canon_dest) {
        return Err(BotError::InvalidInput(
            "import source and destination directories must not overlap".to_owned(),
        ));
    }

    let mut report = ImportReport {
        format,
        imported_files: Vec::new(),
        refused_files: Vec::new(),
        secrets_scrubbed: 0,
    };
    let mut seen_count = 0usize;
    let mut dirs_visited = 0usize;
    walk_import_dir(
        src_dir,
        Path::new(""),
        dest_dir,
        0,
        matcher,
        &mut seen_count,
        &mut dirs_visited,
        &mut report,
    )?;
    Ok(report)
}

fn push_refused(
    report: &mut ImportReport,
    rel_path: String,
    reason: String,
) -> Result<(), BotError> {
    if report.refused_files.len() >= MAX_REFUSED_FILES {
        return Err(BotError::InvalidInput(format!(
            "import refused-file count exceeded {MAX_REFUSED_FILES}"
        )));
    }
    report
        .refused_files
        .push(RefusedImportFile { rel_path, reason });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_import_dir(
    src_root: &Path,
    rel: &Path,
    dest_root: &Path,
    depth: usize,
    matcher: &LinearSecretMatcher,
    seen_count: &mut usize,
    dirs_visited: &mut usize,
    report: &mut ImportReport,
) -> Result<(), BotError> {
    if depth > MAX_IMPORT_DEPTH {
        return Err(BotError::InvalidInput(format!(
            "import directory depth exceeded {MAX_IMPORT_DEPTH}"
        )));
    }
    *dirs_visited = dirs_visited.saturating_add(1);
    if *dirs_visited > MAX_IMPORT_DIRS {
        return Err(BotError::InvalidInput(format!(
            "import directory count exceeded {MAX_IMPORT_DIRS}"
        )));
    }
    let current = if rel.as_os_str().is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel)
    };
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&current)
        .map_err(|e| BotError::Io(format!("read_dir {}: {e}", current.display())))?
    {
        let entry = entry.map_err(|e| BotError::Io(format!("dir entry error: {e}")))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let Some(name) = path.file_name() else {
            continue;
        };
        let next_rel = rel.join(name);
        let rel_str = next_rel.to_string_lossy().replace('\\', "/");
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| BotError::Io(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            push_refused(report, rel_str, "symlink refused during import".to_owned())?;
            continue;
        }
        if meta.file_type().is_dir() {
            let dir_name = name.to_string_lossy();
            if is_forbidden_dir_segment(&dir_name) {
                push_refused(
                    report,
                    rel_str,
                    format!("forbidden sensitive directory '{dir_name}'"),
                )?;
                continue;
            }
            walk_import_dir(
                src_root,
                &next_rel,
                dest_root,
                depth + 1,
                matcher,
                seen_count,
                dirs_visited,
                report,
            )?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        *seen_count = seen_count.saturating_add(1);
        if *seen_count > MAX_IMPORT_FILES {
            return Err(BotError::InvalidInput(format!(
                "import file count exceeded {MAX_IMPORT_FILES}"
            )));
        }

        let bytes = match read_regular_file_bounded(&path, MAX_IMPORT_FILE_BYTES) {
            Ok(b) => b,
            Err(e) => {
                push_refused(report, rel_str, e.to_string())?;
                continue;
            }
        };

        if let Err(e) = validate_import_file(&next_rel, &bytes) {
            push_refused(report, rel_str, e.to_string())?;
            continue;
        }

        let Ok(text) = String::from_utf8(bytes) else {
            push_refused(report, rel_str, "binary non-UTF-8 file refused".to_owned())?;
            continue;
        };

        let (scrubbed, scrubbed_count) = scrub_bot_secrets(&text, matcher);
        report.secrets_scrubbed = report.secrets_scrubbed.saturating_add(scrubbed_count);
        let dest_path = dest_root.join(&next_rel);
        write_private_file(&dest_path, scrubbed.as_bytes())?;
        report.imported_files.push(rel_str);
    }
    Ok(())
}

#[cfg(test)]
mod utf8_scrub_tests {
    use super::*;

    #[test]
    fn scrub_bot_secrets_handles_multibyte_utf8_keys_without_panicking() {
        let matcher = LinearSecretMatcher::new();
        // Multi-byte UTF-8 key spans byte index 7 ("é" is 2 bytes, so 4 × "é" = 8 bytes).
        let input = "éééé=supersecretvalue\nEXPORT api_key=supersecretvalue\n";
        let (scrubbed, count) = scrub_bot_secrets(input, &matcher);
        assert_eq!(count, 1);
        assert!(scrubbed.contains("éééé=supersecretvalue\n"));
        assert!(scrubbed.contains("EXPORT api_key= \"[REDACTED:SRX]\"\n"));
    }

    #[test]
    fn scrub_bot_secrets_redacts_json_base64_values_tab_bearer_and_prefixed_keys() {
        let matcher = LinearSecretMatcher::new();
        let input = concat!(
            "\"token\": \"dG9rZW4tc2VjcmV0LXZhbHVl==\",\n",
            "api_key: foo=barbaz12345\n",
            "OPENAI_API_KEY=\"sk-live-1234567890abcdef\"\n",
            "auth = \"Bearer\t  eyJhbGciOiJIUzI1NiJ9.abcdef\"\n",
        );
        let (scrubbed, count) = scrub_bot_secrets(input, &matcher);
        assert!(count >= 4, "expected >= 4 redactions, got {count}");
        assert!(!scrubbed.contains("dG9rZW4tc2VjcmV0LXZhbHVl=="));
        assert!(!scrubbed.contains("foo=barbaz12345"));
        assert!(!scrubbed.contains("sk-live-1234567890abcdef"));
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
    }

    #[test]
    fn import_bot_dir_prunes_sensitive_directories_without_exhausting_file_budget() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("srx-bots-prune-{pid}-{nanos}"));
        let src = root.join("src");
        let dst = root.join("dst");
        let git_objs = src.join(".git").join("objects");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&git_objs).unwrap_or_else(|e| panic!("mkdir .git: {e}"));
        for i in 0..(MAX_IMPORT_FILES + 5) {
            fs::write(git_objs.join(format!("obj-{i}")), b"blob")
                .unwrap_or_else(|e| panic!("write obj: {e}"));
        }
        fs::write(src.join("SOUL.md"), "# Safe bot\n")
            .unwrap_or_else(|e| panic!("write soul: {e}"));

        let matcher = LinearSecretMatcher::new();
        let report = import_bot_dir(ImportFormat::OpenClaw, &src, &dst, &matcher)
            .unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(report.imported_files, vec!["SOUL.md".to_owned()]);
        assert_eq!(report.refused_files.len(), 1);
        assert_eq!(report.refused_files[0].rel_path, ".git");
        assert!(!dst.join(".git").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
