use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_DOC_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_VERSION_BYTES: u64 = 4 * 1024;
pub(crate) const MAX_CACHE_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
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
pub(crate) const fn unix_o_nofollow() -> i32 {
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
pub(crate) const fn unix_o_nofollow() -> i32 {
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
pub(crate) const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
pub(crate) const fn unix_o_nonblock() -> i32 {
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
pub(crate) const fn unix_o_nonblock() -> i32 {
    0
}

pub(crate) fn read_file_bounded_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlink: {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("refusing to read non-file: {}", path.display()));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("refusing to read non-file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "file changed between stat and open: {}",
                path.display()
            ));
        }
    }
    if fmeta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds maximum size ({} > {max_bytes} bytes)",
            path.display(),
            fmeta.len()
        ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file {} exceeded maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

pub(crate) fn atomic_write_nofollow(
    path: &Path,
    data: &[u8],
    restrictive_mode: bool,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(pmeta) = fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-directory parent: {}",
            parent.display()
        ));
    }
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|e| format!("failed to inspect {}: {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
        return Err(format!(
            "refusing symlink or non-directory parent: {}",
            parent.display()
        ));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| format!("invalid output path: {}", path.display()))?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mode = if restrictive_mode { 0o600 } else { 0o644 };
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock())
            .mode(mode);
    }
    #[cfg(not(unix))]
    let _ = restrictive_mode;

    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create temp file {}: {e}", tmp.display()))?;
    let tmp_meta = file
        .metadata()
        .map_err(|e| format!("failed to stat temp file {}: {e}", tmp.display()))?;
    if !tmp_meta.file_type().is_file() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("refusing non-regular temp file: {}", tmp.display()));
    }

    let write_res = file
        .write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to write temp file {}: {e}", tmp.display()));
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            path.display()
        ));
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "failed to rename {} to {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn is_bidi_or_invisible_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'
            | '\u{0080}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub fn has_unsafe_control(s: &str) -> bool {
    s.chars().any(is_bidi_or_invisible_control)
}

pub(crate) fn contains_unsafe_control(s: &str) -> bool {
    has_unsafe_control(s)
}

pub(crate) fn strip_unsafe_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            '\n' | '\r' | '\t' => out.push(' '),
            _ => {
                if !is_bidi_or_invisible_control(ch) {
                    out.push(ch);
                }
            }
        }
    }
    out
}

pub fn sanitize_terminal_text(raw: &str) -> String {
    strip_unsafe_controls(raw)
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim();
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}

pub(crate) fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 128
        && !slug.starts_with('-')
        && !slug.starts_with('.')
        && !slug.ends_with('.')
        && !slug.contains("..")
        && !is_windows_reserved_name(slug)
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn is_valid_owner_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if owner.is_empty() || owner.len() > 39 || name.is_empty() || name.len() > 100 {
        return false;
    }
    if !owner.as_bytes()[0].is_ascii_alphanumeric()
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return false;
    }
    if !name.as_bytes()[0].is_ascii_alphanumeric()
        || name.contains("..")
        || name.ends_with(".git")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    true
}

pub(crate) fn is_valid_git_sha(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_safe_http_header_value(val: &str, max_len: usize) -> bool {
    !val.is_empty() && val.len() <= max_len && val.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

pub(crate) fn is_safe_github_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com/") else {
        return false;
    };
    if url.len() > 512
        || url.contains("..")
        || url.contains('\\')
        || !url.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return false;
    }
    let mut parts = rest.split('/');
    let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
        return false;
    };
    if owner.is_empty() || repo.is_empty() {
        return false;
    }
    is_valid_owner_repo(&format!("{owner}/{repo}"))
}

pub(crate) fn is_safe_rel_subpath(rel: &str) -> bool {
    if rel.is_empty()
        || rel.len() > 256
        || contains_unsafe_control(rel)
        || rel.contains('\\')
        || rel.contains(':')
        || rel.starts_with('-')
    {
        return false;
    }
    let mut count = 0usize;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                let Some(s) = seg.to_str() else {
                    return false;
                };
                if s.is_empty()
                    || s.starts_with('-')
                    || s.starts_with(' ')
                    || s.ends_with(' ')
                    || s.ends_with('.')
                    || is_windows_reserved_name(s)
                {
                    return false;
                }
                count += 1;
            }
            _ => return false,
        }
    }
    count >= 1
}

pub(crate) fn validate_local_checkout(root: &Path, rel: &str) -> Result<PathBuf, String> {
    if !is_safe_rel_subpath(rel) {
        return Err(format!("unsafe local_checkout path: {rel}"));
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return Err(format!("unsafe local_checkout path: {rel}"));
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("failed to inspect checkout {}: {e}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked local_checkout path: {}",
                cur.display()
            ));
        }
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("failed to canonicalize root {}: {e}", root.display()))?;
    let canon_cur = fs::canonicalize(&cur)
        .map_err(|e| format!("failed to canonicalize checkout {}: {e}", cur.display()))?;
    if !canon_cur.starts_with(&canon_root) || canon_cur == canon_root {
        return Err(format!("local_checkout escapes repository root: {rel}"));
    }
    Ok(canon_cur)
}

pub(crate) fn escape_curl_config_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_nofollow_writes_regular_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-track-safety-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("out.json");
        if let Err(e) = atomic_write_nofollow(&target, b"{}\n", true) {
            panic!("atomic write failed: {e}");
        }
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"{}\n"[..]));

        #[cfg(unix)]
        {
            let link_file = dir.join("link.json");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link_file) {
                panic!("symlink file failed: {e}");
            }
            assert!(atomic_write_nofollow(&link_file, b"{}", true).is_err());

            let link_dir = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(atomic_write_nofollow(&link_dir.join("x.json"), b"{}", true).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
