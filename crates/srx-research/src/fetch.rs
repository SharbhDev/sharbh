//! Clean-room local full-text cache under `.srx/research-cache/` (gitignored; zero PDFs in Git).

use crate::json::JsonValue;
use crate::model::{CACHE_DIR_REL_PATH, CACHE_INDEX_REL_PATH, PaperRecord, now_utc_iso, safe_slug};
use crate::sha256::sha256_hex;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const USER_AGENT: &str = concat!(
    "SharbhResearch/",
    env!("CARGO_PKG_VERSION"),
    " (mailto:sarvex.jatasra@gmail.com)"
);
/// Maximum allowed byte length for outbound research URLs.
pub const MAX_FETCH_URL_BYTES: usize = 2_048;
/// Maximum allowed cached PDF file size (`50 MiB`).
pub const MAX_CACHE_PDF_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum allowed cached extracted text size (`16 MiB`).
pub const MAX_CACHE_TEXT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum allowed cache index JSON size (`8 MiB`).
pub const MAX_CACHE_INDEX_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum allowed committed research document/ledger size (`16 MiB`).
pub(crate) const MAX_RESEARCH_DOC_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DOMAIN_SLUG_BYTES: usize = 128;
const MAX_CMD_STDOUT_BYTES: usize = 64 * 1024;
const MAX_CMD_STDERR_BYTES: usize = 64 * 1024;
const CURL_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(70);
const PDF_EXTRACT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
}

enum BoundedCommandError {
    Spawn(std::io::Error),
    TimedOut,
    Io(String),
}

impl BoundedCommandError {
    fn describe(&self, label: &str) -> String {
        match self {
            Self::Spawn(e) => format!("failed to run {label}: {e}"),
            Self::TimedOut => format!("{label} timed out"),
            Self::Io(msg) => format!("{label} failed: {msg}"),
        }
    }
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io(
            "stdout pipe unavailable".to_owned(),
        ));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io(
            "stderr pipe unavailable".to_owned(),
        ));
    };

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_reader(stdout_pipe, max_stdout_bytes));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(BoundedCommandError::TimedOut);
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(BoundedCommandError::Io(e.to_string()));
            }
        }
    };

    let stdout_res = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
    let _ = stderr_handle.join();
    let stdout = stdout_res.map_err(|e| BoundedCommandError::Io(e.to_string()))?;
    Ok(BoundedCommandOutput { status, stdout })
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0;

pub(crate) const fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const fn is_invisible_format(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'..='\u{2064}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Strips ANSI/VT escapes, C1 controls, control characters, and invisible format characters.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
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
            _ => {
                if !ch.is_control() && !is_invisible_format(ch) {
                    out.push(ch);
                }
            }
        }
    }
    out
}

fn is_numeric_ipv4_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        label.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if !(1..=4).contains(&labels.len()) {
        return false;
    }
    if !labels.iter().all(|l| is_numeric_ipv4_label(l)) {
        return false;
    }
    // Any valid canonical dotted-quad is parsed directly by `IpAddr::parse`; non-canonical
    // forms (decimal integer, hex, octal, shorthand) must be blocked outright.
    trimmed.parse::<std::net::Ipv4Addr>().is_err()
        || labels
            .iter()
            .any(|l| (l.len() > 1 && l.starts_with('0')) || l.starts_with("0x"))
}

fn is_blocked_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 0
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // RFC 6598 CGNAT 100.64.0.0/10
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
        // RFC 2544 benchmarking 198.18.0.0/15
        || (oct[0] == 198 && (18..=19).contains(&oct[1]))
        // Reserved 240.0.0.0/4
        || oct[0] >= 240
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(v4);
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // IPv4-compatible ::/96
                || segs[0..6] == [0; 6]
                // NAT64 64:ff9b::/96
                || (segs[0] == 0x0064 && segs[1] == 0xff9b)
                // Documentation 2001:db8::/32
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                // Unique local fc00::/7
                || (seg0 & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Validates that an outbound research URL uses `https://` with a non-SSRF public host.
pub fn validate_fetch_url(url: &str) -> Result<(), String> {
    if url.is_empty()
        || url.len() > MAX_FETCH_URL_BYTES
        || url.starts_with('-')
        || url.contains('\\')
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return Err(format!("invalid or unsafe fetch URL: {url}"));
    }
    let Some(rest) = url
        .get(..8)
        .and_then(|scheme| scheme.eq_ignore_ascii_case("https://").then(|| &url[8..]))
    else {
        return Err(format!("fetch URL must use https://: {url}"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("fetch URL has empty authority or userinfo: {url}"));
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = after_open.split_once(']') else {
            return Err(format!("fetch URL has malformed IPv6 host: {url}"));
        };
        if ipv6_str.contains('%') {
            return Err(format!("fetch URL IPv6 zone ID is forbidden: {url}"));
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err(format!("fetch URL has malformed IPv6 authority: {url}"));
            };
            let port = port_str
                .parse::<u16>()
                .map_err(|_| format!("fetch URL has invalid port: {url}"))?;
            if port == 0 {
                return Err(format!("fetch URL port must be >= 1: {url}"));
            }
        }
        ipv6_str
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(format!("fetch URL has malformed authority: {url}"));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("fetch URL has invalid port: {url}"))?;
        if port == 0 {
            return Err(format!("fetch URL port must be >= 1: {url}"));
        }
        h
    } else {
        authority
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(format!("fetch URL targets blocked host: {host_lower}"));
    }
    if is_non_canonical_numeric_ipv4(&host_lower) {
        return Err(format!(
            "fetch URL targets non-canonical numeric IPv4 host: {host_lower}"
        ));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err(format!("fetch URL targets blocked IP literal: {ip}"));
    }
    Ok(())
}

/// Validates that a research cache domain directory slug is strictly single-segment safe ASCII.
pub fn validate_domain_slug(domain: &str) -> Result<(), String> {
    if domain.is_empty()
        || domain.len() > MAX_DOMAIN_SLUG_BYTES
        || domain.contains("..")
        || domain.contains('/')
        || domain.contains('\\')
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid research domain slug: `{domain}`"));
    }
    Ok(())
}

pub(crate) fn reject_if_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing symlink path: {}", path.display()));
    }
    Ok(())
}

pub(crate) fn read_bounded_regular_nofollow(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let pre_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if pre_meta.file_type().is_symlink() {
        return Err(format!("refusing symlink path: {}", path.display()));
    }
    if !pre_meta.file_type().is_file() {
        return Err(format!("path is not a regular file: {}", path.display()));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("path is not a regular file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(format!(
                "file changed between stat and open: {}",
                path.display()
            ));
        }
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {max_bytes} B limit ({} B)",
            path.display(),
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file {} grew past {max_bytes} B limit while reading",
            path.display()
        ));
    }
    Ok(buf)
}

pub(crate) fn read_bounded_utf8_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_bounded_regular_nofollow(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

/// Reads a bounded UTF-8 regular file while refusing symlinks and FIFOs.
pub fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    read_bounded_utf8_nofollow(path, max_bytes)
}

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file_atomic_inner(path, bytes, false)
}

fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file_atomic_inner(path, bytes, true)
}

fn reject_if_symlink_or_non_regular(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing symlink or non-regular path: {}",
            path.display()
        ));
    }
    Ok(())
}

fn write_file_atomic_inner(path: &Path, bytes: &[u8], mode_0600: bool) -> Result<(), String> {
    reject_if_symlink_or_non_regular(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_if_symlink(parent)?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    reject_if_symlink(parent)?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("non-UTF-8 filename for {}", path.display()))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        if mode_0600 {
            opts.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = mode_0600;
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;
    let tmp_meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to stat {}: {err}", tmp_path.display()));
        }
    };
    if !tmp_meta.file_type().is_file() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "refusing non-regular temp file: {}",
            tmp_path.display()
        ));
    }
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write {}: {err}", tmp_path.display()));
    }
    drop(file);
    if let Err(err) = reject_if_symlink_or_non_regular(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename {} to {}: {err}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOutcome {
    pub canonical_id: String,
    pub pdf_path: String,
    pub pdf_sha256: String,
    pub text_path: Option<String>,
    pub text_sha256: Option<String>,
    pub extractor: Option<String>,
    pub warning: Option<String>,
}

pub fn fetch_paper(root: &Path, paper: &PaperRecord) -> Result<FetchOutcome, String> {
    let pdf_url = paper
        .pdf_url
        .as_deref()
        .ok_or_else(|| format!("paper `{}` has no pdf_url", paper.canonical_id))?;
    validate_fetch_url(pdf_url)?;
    validate_domain_slug(&paper.domain)?;

    let cache_root = root.join(CACHE_DIR_REL_PATH);
    reject_if_symlink(&cache_root)?;
    let cache_dir = cache_root.join(&paper.domain);
    reject_if_symlink(&cache_dir)?;
    fs::create_dir_all(&cache_dir)
        .map_err(|e| format!("failed to create {}: {e}", cache_dir.display()))?;
    reject_if_symlink(&cache_dir)?;

    let stem = safe_slug(&paper.pinned_id);
    let pdf_file = cache_dir.join(format!("{stem}.pdf"));
    let md_file = cache_dir.join(format!("{stem}.md"));
    reject_if_symlink(&pdf_file)?;
    reject_if_symlink(&md_file)?;

    let pdf_exists = match fs::symlink_metadata(&pdf_file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("failed to stat {}: {e}", pdf_file.display())),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(format!(
                "refusing symlink or non-file cache path: {}",
                pdf_file.display()
            ));
        }
        Ok(_) => true,
    };

    if !pdf_exists {
        let pdf_str = pdf_file
            .to_str()
            .ok_or_else(|| "non-UTF-8 cache path".to_owned())?;
        let mut curl_cmd = Command::new("curl");
        curl_cmd.args([
            "-q",
            "-sS",
            "-L",
            "--fail",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--max-filesize",
            "52428800",
            "--connect-timeout",
            "10",
            "--max-time",
            "60",
            "-A",
            USER_AGENT,
            "-o",
            pdf_str,
            "--",
            pdf_url,
        ]);
        let output = run_command_bounded(
            &mut curl_cmd,
            CURL_DOWNLOAD_TIMEOUT,
            MAX_CMD_STDOUT_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .map_err(|e| {
            let _ = fs::remove_file(&pdf_file);
            e.describe("curl")
        })?;
        if !output.status.success() {
            let _ = fs::remove_file(&pdf_file);
            return Err(format!("curl failed downloading {pdf_url}"));
        }
    }

    let pdf_bytes = read_bounded_regular_nofollow(&pdf_file, MAX_CACHE_PDF_BYTES)?;
    if pdf_bytes.len() < 5 || !pdf_bytes.starts_with(b"%PDF-") {
        let _ = fs::remove_file(&pdf_file);
        return Err(format!(
            "downloaded payload for `{}` is not a valid PDF",
            paper.canonical_id
        ));
    }
    let pdf_sha256 = sha256_hex(&pdf_bytes);

    let md_exists = match fs::symlink_metadata(&md_file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("failed to stat {}: {e}", md_file.display())),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(format!(
                "refusing symlink or non-file cache path: {}",
                md_file.display()
            ));
        }
        Ok(_) => true,
    };

    let (text_path, text_sha256, extractor, warning) = if md_exists {
        let bytes = read_bounded_regular_nofollow(&md_file, MAX_CACHE_TEXT_BYTES)?;
        (
            Some(rel_to_root(root, &md_file)),
            Some(sha256_hex(&bytes)),
            Some("cached".to_owned()),
            None,
        )
    } else {
        match extract_pdf_text(&pdf_file, &md_file) {
            Ok(tool) => {
                let bytes = read_bounded_regular_nofollow(&md_file, MAX_CACHE_TEXT_BYTES)?;
                (
                    Some(rel_to_root(root, &md_file)),
                    Some(sha256_hex(&bytes)),
                    Some(tool),
                    None,
                )
            }
            Err(warn) => (None, None, None, Some(warn)),
        }
    };

    let outcome = FetchOutcome {
        canonical_id: paper.canonical_id.clone(),
        pdf_path: rel_to_root(root, &pdf_file),
        pdf_sha256,
        text_path,
        text_sha256,
        extractor,
        warning,
    };
    update_cache_index(root, &outcome)?;
    Ok(outcome)
}

fn extract_pdf_text(pdf_path: &Path, md_path: &Path) -> Result<String, String> {
    reject_if_symlink(pdf_path)?;
    reject_if_symlink(md_path)?;
    let pdf_str = pdf_path
        .to_str()
        .ok_or_else(|| "non-UTF-8 pdf path".to_owned())?;
    let md_str = md_path
        .to_str()
        .ok_or_else(|| "non-UTF-8 md path".to_owned())?;
    if pdf_str.starts_with('-') || md_str.starts_with('-') {
        return Err("refusing leading-dash cache path".to_owned());
    }

    // Try poppler `pdftotext` first.
    let mut pdftotext_cmd = Command::new("pdftotext");
    pdftotext_cmd.args(["-layout", "--", pdf_str, md_str]);
    if let Ok(out) = run_command_bounded(
        &mut pdftotext_cmd,
        PDF_EXTRACT_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    ) && out.status.success()
        && fs::symlink_metadata(md_path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        return Ok("pdftotext".to_owned());
    }

    // Fallback to Python `pypdfium2` or `pypdf` if installed locally.
    let py_script = "\
import sys
pdf_path, md_path = sys.argv[1], sys.argv[2]
try:
    import pypdfium2
    pdf = pypdfium2.PdfDocument(pdf_path)
    pages = [f'<!-- page {i+1} -->\\n' + pdf[i].get_textpage().get_text_bounded() for i in range(len(pdf))]
    open(md_path, 'w', encoding='utf-8').write('\\n\\n'.join(pages))
    print('pypdfium2')
    sys.exit(0)
except Exception:
    pass
try:
    from pypdf import PdfReader
    reader = PdfReader(pdf_path)
    pages = [f'<!-- page {i+1} -->\\n' + (p.extract_text() or '') for i, p in enumerate(reader.pages)]
    open(md_path, 'w', encoding='utf-8').write('\\n\\n'.join(pages))
    print('pypdf')
    sys.exit(0)
except Exception:
    pass
sys.exit(2)
";
    let mut py_cmd = Command::new("python3");
    py_cmd.args(["-I", "-c", py_script, pdf_str, md_str]);
    if let Ok(out) = run_command_bounded(
        &mut py_cmd,
        PDF_EXTRACT_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    ) && out.status.success()
        && fs::symlink_metadata(md_path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        let tool = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        return Ok(if tool.is_empty() {
            "python3-pdf".to_owned()
        } else {
            tool
        });
    }

    Err("no local PDF text extractor found (install pdftotext, pypdfium2, or pypdf)".to_owned())
}

fn update_cache_index(root: &Path, outcome: &FetchOutcome) -> Result<(), String> {
    let idx_path = root.join(CACHE_INDEX_REL_PATH);
    reject_if_symlink(&idx_path)?;
    let idx_exists = match fs::symlink_metadata(&idx_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("failed to stat {}: {e}", idx_path.display())),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(format!(
                "refusing symlink or non-file cache index: {}",
                idx_path.display()
            ));
        }
        Ok(_) => true,
    };
    let mut index = if idx_exists {
        let bytes = read_bounded_regular_nofollow(&idx_path, MAX_CACHE_INDEX_BYTES)?;
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("non-UTF-8 cache index {}: {e}", idx_path.display()))?;
        JsonValue::parse(&text).unwrap_or_else(|_| empty_index())
    } else {
        empty_index()
    };

    let mut items_obj = match index.get("items").and_then(JsonValue::as_object) {
        Some(entries) => JsonValue::Object(entries.to_vec()),
        None => JsonValue::empty_object(),
    };

    let mut rec = JsonValue::empty_object();
    rec.set("pdf_path", JsonValue::String(outcome.pdf_path.clone()));
    rec.set("pdf_sha256", JsonValue::String(outcome.pdf_sha256.clone()));
    rec.set(
        "text_path",
        JsonValue::opt_string(outcome.text_path.as_deref()),
    );
    rec.set(
        "text_sha256",
        JsonValue::opt_string(outcome.text_sha256.as_deref()),
    );
    rec.set(
        "extractor",
        JsonValue::opt_string(outcome.extractor.as_deref()),
    );
    rec.set("fetched_utc", JsonValue::String(now_utc_iso()));

    items_obj.set(&outcome.canonical_id, rec);
    index.set(
        "schema",
        JsonValue::String("sharbh.research-cache/v1".to_owned()),
    );
    index.set("items", items_obj);

    write_file_atomic_0600(&idx_path, index.to_pretty_string().as_bytes())
}

fn empty_index() -> JsonValue {
    let mut obj = JsonValue::empty_object();
    obj.set(
        "schema",
        JsonValue::String("sharbh.research-cache/v1".to_owned()),
    );
    obj.set("items", JsonValue::empty_object());
    obj
}

fn rel_to_root(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_reader_caps_oversized_output() {
        let payload = vec![b'a'; 20_000];
        let kept = drain_bounded_reader(payload.as_slice(), 256)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(kept.len(), 256);
    }

    #[test]
    fn run_command_bounded_enforces_timeout_and_reaps_child() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let res = run_command_bounded(&mut cmd, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(
            matches!(res, Err(BoundedCommandError::TimedOut)),
            "hanging command must time out"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn write_file_atomic_inner_writes_regular_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-research-fetch-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("doc.md");
        if let Err(e) = write_file_atomic_inner(&target, b"# ok\n", true) {
            panic!("atomic write failed: {e}");
        }
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"# ok\n"[..]));

        #[cfg(unix)]
        {
            let link = dir.join("link.md");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(write_file_atomic_inner(&link, b"x", true).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
