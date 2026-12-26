//! Origin-aware, explicit-only `srx update` with pure-Rust OpenSSH `SSHSIG` v1 Ed25519 verification.

use crate::audit::{is_unsafe_path_char, sanitize_terminal_text};
use clap::Args;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_ALLOWED_SIGNERS: &str = "\
sarvex@sharbh,sarvex.jatasra@gmail.com namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp\n\
sarvex@sharbh,sarvex@shulni,sarvex@prangri namespaces=\"file\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO6oLQQzoAkKedvVeYW6dK36F9UdaPZOJvqZ/GTLkWwu\n\
sarvex@sharbh,sarvex.jatasra@gmail.com namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGcKMrbhsbiPIB+ldrxoVjnPuZPPqbSfPUMksLO7VSTk";
pub const DEFAULT_PRINCIPAL: &str = "sarvex@sharbh";
pub const DEFAULT_NAMESPACE: &str = "file";

const ALLOWED_DOWNLOAD_PREFIX: &str = "https://github.com/SharbhDev/sharbh/releases/download/";
const RELEASES_API_URL: &str = "https://api.github.com/repos/SharbhDev/sharbh/releases";
const MAX_SIGNERS_BYTES: u64 = 64 * 1024;
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_SIG_BYTES: u64 = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DOWNLOAD_URL_BYTES: usize = 2_048;
const MAX_STAGED_DEPTH: usize = 16;
const MAX_ARCHIVE_ENTRIES: usize = 4_096;
const RELEASE_QUERY_TIMEOUT: Duration = Duration::from_secs(35);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(135);
const ARCHIVE_LIST_TIMEOUT: Duration = Duration::from_secs(60);
const ARCHIVE_EXTRACT_TIMEOUT: Duration = Duration::from_secs(120);
const SMOKE_VERSION_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RELEASE_QUERY_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARCHIVE_LIST_BYTES: usize = 4 * 1024 * 1024;
const MAX_SUBPROCESS_LOG_BYTES: usize = 64 * 1024;
const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(10);
const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle = std::thread::spawn(move || drain_bounded_stream(stdout_pipe, max_stdout));
    let stderr_handle = std::thread::spawn(move || drain_bounded_stream(stderr_pipe, max_stderr));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(SUBPROCESS_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}
const SSHSIG_END: &str = "-----END SSH SIGNATURE-----";
const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Check for updates and verify signatures without modifying installed files.
    #[arg(long)]
    pub check: bool,
    /// Release channel to query (stable, alpha, beta, or rc).
    #[arg(long)]
    pub channel: Option<String>,
    /// Offline airgapped directory containing SHA256SUMS, SHA256SUMS.sig, feed JSON, and archive.
    #[arg(long)]
    pub from_dir: Option<PathBuf>,
    /// Optional custom allowed_signers file (defaults to compiled Sharbh release key).
    #[arg(long)]
    pub signers: Option<PathBuf>,
    /// Override standalone installation prefix (rejected if symlink).
    #[arg(long)]
    pub install_prefix: Option<PathBuf>,
    /// Apply the verified update on standalone installs (without --yes, runs check/plan only).
    #[arg(long)]
    pub yes: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallOrigin {
    HomebrewFormula { formula: String },
    MacOsAppBundle,
    Scoop,
    SystemPackage,
    Cargo,
    Standalone { prefix: PathBuf, unix_libexec: bool },
}

#[derive(Debug, Clone, Serialize)]
struct ArtifactRef {
    filename: String,
    target: String,
    bytes: u64,
    sha256: String,
    url: String,
}

#[derive(Debug, Clone, Serialize)]
struct UpdateReport {
    current_version: String,
    latest_version: String,
    channel: String,
    target: String,
    origin: InstallOrigin,
    update_available: bool,
    applied: bool,
    verified_signer: String,
    managed_hint: Option<String>,
    artifact: ArtifactRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreKind {
    Checkpoint,
    Alpha,
    Beta,
    Rc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<(PreKind, u64)>,
}

impl SemVer {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let (core, pre_str) = match trimmed.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (trimmed, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(format!("invalid SemVer '{raw}'"));
        }
        let major = parse_num(parts[0], raw)?;
        let minor = parse_num(parts[1], raw)?;
        let patch = parse_num(parts[2], raw)?;
        let pre = match pre_str {
            None => None,
            Some(p) => {
                if let Some(r_num) = p.strip_prefix('r')
                    && !r_num.is_empty()
                    && !r_num.contains('.')
                {
                    let num = parse_num(r_num, raw)?;
                    if num == 0 {
                        return Err(format!("prerelease number must be >= 1 in '{raw}'"));
                    }
                    Some((PreKind::Checkpoint, num))
                } else {
                    let (kind_s, num_s) = p
                        .split_once('.')
                        .ok_or_else(|| format!("invalid prerelease in '{raw}'"))?;
                    let kind = match kind_s {
                        "alpha" => PreKind::Alpha,
                        "beta" => PreKind::Beta,
                        "rc" => PreKind::Rc,
                        _ => {
                            return Err(format!(
                                "unsupported prerelease tag '{kind_s}' in '{raw}'"
                            ));
                        }
                    };
                    let num = parse_num(num_s, raw)?;
                    if num == 0 {
                        return Err(format!("prerelease number must be >= 1 in '{raw}'"));
                    }
                    Some((kind, num))
                }
            }
        };
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    fn key(&self) -> (u64, u64, u64, u8, u64) {
        let (rank, num) = match self.pre {
            Some((PreKind::Checkpoint, n)) => (0, n),
            Some((PreKind::Alpha, n)) => (1, n),
            Some((PreKind::Beta, n)) => (2, n),
            Some((PreKind::Rc, n)) => (3, n),
            None => (4, 0),
        };
        (self.major, self.minor, self.patch, rank, num)
    }

    fn default_channel(&self) -> &'static str {
        match self.pre {
            Some((PreKind::Checkpoint | PreKind::Alpha, _)) => "alpha",
            Some((PreKind::Beta, _)) => "beta",
            Some((PreKind::Rc, _)) => "rc",
            None => "stable",
        }
    }
}

fn parse_num(part: &str, full: &str) -> Result<u64, String> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid numeric segment '{part}' in '{full}'"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("leading zero not allowed in '{full}'"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("numeric overflow in '{full}'"))
}

fn is_newer(candidate: &SemVer, current: &SemVer) -> bool {
    candidate.key() > current.key()
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(is_unsafe_path_char)
}

fn validate_update_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.to_string_lossy().chars().any(is_unsafe_path_char)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{label} path '{}' is empty, traverses '..', or contains control/BiDi characters",
            path.display()
        ));
    }
    Ok(())
}

fn read_regular_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    validate_update_path(path, "update file")?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds size limit ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("'{}' changed during open", path.display()));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "'{}' grew beyond size limit ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(buf)
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex_file(path: &Path) -> Result<String, String> {
    validate_update_path(path, "archive")?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(format!(
            "'{}' exceeds max archive size ({MAX_ARCHIVE_BYTES} bytes)",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("'{}' changed during open", path.display()));
        }
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ARCHIVE_BYTES {
            return Err(format!(
                "'{}' grew beyond max archive size ({MAX_ARCHIVE_BYTES} bytes)",
                path.display()
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, String> {
    let compact: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    if !compact.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((compact.len() / 4) * 3);
    for (idx, chunk) in compact.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == compact.len() / 4;
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0F) != 0 {
                    return Err("invalid base64 padding or trailing bits".to_owned());
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_raw, b'=') => {
                if !is_last {
                    return Err("invalid base64 mid-stream padding".to_owned());
                }
                let c = b64_val(c_raw).ok_or_else(|| "invalid base64 character".to_owned())?;
                if (c & 0x03) != 0 {
                    return Err("invalid base64 trailing bits".to_owned());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (b'=', _) => {
                return Err("invalid base64 padding sequence".to_owned());
            }
            (c_raw, d_raw) => {
                let c = b64_val(c_raw).ok_or_else(|| "invalid base64 character".to_owned())?;
                let d = b64_val(d_raw).ok_or_else(|| "invalid base64 character".to_owned())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or_else(|| "SSH wire offset overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated SSH wire data".to_owned())?;
        self.pos = end;
        slice
            .try_into()
            .map_err(|_| "invalid SSH wire length".to_owned())
    }

    fn read_u32_be(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    fn read_string(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_u32_be()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "SSH string length overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated SSH string".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn ensure_eof(&self) -> Result<(), String> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err("unexpected trailing bytes in SSH wire data".to_owned())
        }
    }
}

fn push_ssh_string(dst: &mut Vec<u8>, data: &[u8]) -> Result<(), String> {
    let len = u32::try_from(data.len()).map_err(|_| "SSH string exceeds u32".to_owned())?;
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(data);
    Ok(())
}

fn split_signers_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_quotes {
        return Err("unclosed quote in allowed_signers line".to_owned());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn decode_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], String> {
    let mut reader = WireReader::new(blob);
    let key_type = reader.read_string()?;
    if key_type != b"ssh-ed25519" {
        return Err("unsupported SSH public key type (expected ssh-ed25519)".to_owned());
    }
    let key_bytes = reader.read_string()?;
    reader.ensure_eof()?;
    key_bytes
        .try_into()
        .map_err(|_| "invalid ssh-ed25519 public key length (expected 32 bytes)".to_owned())
}

fn parse_strict_ed25519_key(pk_bytes: &[u8; 32]) -> Result<VerifyingKey, String> {
    if *pk_bytes == [0u8; 32] {
        return Err("all-zero Ed25519 public key rejected".to_owned());
    }
    let vk = VerifyingKey::from_bytes(pk_bytes)
        .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
    if vk.is_weak() {
        return Err("weak small-order Ed25519 public key rejected".to_owned());
    }
    Ok(vk)
}

fn parse_allowed_signers(
    text: &str,
    principal: &str,
    namespace: &str,
) -> Result<Vec<[u8; 32]>, String> {
    if principal.is_empty() || namespace.is_empty() {
        return Err("allowed_signers principal and namespace must not be empty".to_owned());
    }
    let mut keys = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = split_signers_tokens(line)?;
        if tokens.len() < 3 {
            continue;
        }
        let principals = &tokens[0];
        if !principals.split(',').any(|p| p.trim() == principal) {
            continue;
        }
        let mut idx = 1usize;
        let mut namespace_allowed = true;
        if tokens[idx] != "ssh-ed25519" && !tokens[idx].starts_with("ssh-") {
            let opts = &tokens[idx];
            let mut saw_namespaces = false;
            for raw_opt in split_signer_options(opts)? {
                let opt = raw_opt.trim();
                if opt.is_empty() {
                    return Err("empty option in allowed_signers entry".to_owned());
                }
                let lower = opt.to_ascii_lowercase();
                if lower == "cert-authority" {
                    return Err(
                        "cert-authority entries are forbidden in allowed_signers".to_owned()
                    );
                }
                if lower.starts_with("namespaces=") {
                    if saw_namespaces {
                        return Err(
                            "duplicate namespaces option in allowed_signers entry".to_owned()
                        );
                    }
                    saw_namespaces = true;
                    let val = &opt["namespaces=".len()..];
                    let list = if let Some(after_q) = val.strip_prefix('"') {
                        let Some(end_q) = after_q.strip_suffix('"') else {
                            return Err(
                                "unclosed quote in allowed_signers namespaces option".to_owned()
                            );
                        };
                        end_q
                    } else {
                        val
                    };
                    namespace_allowed = list.split(',').any(|ns| ns.trim() == namespace);
                } else {
                    return Err(format!("unsupported allowed_signers option '{opt}'"));
                }
            }
            idx += 1;
        }
        if !namespace_allowed || idx + 1 >= tokens.len() {
            continue;
        }
        if tokens[idx] != "ssh-ed25519" {
            continue;
        }
        let blob = decode_base64_strict(&tokens[idx + 1])?;
        let pk_bytes = decode_ed25519_pubkey_blob(&blob)?;
        let _ = parse_strict_ed25519_key(&pk_bytes)?;
        keys.push(pk_bytes);
    }
    if keys.is_empty() {
        return Err(format!(
            "no authorized ssh-ed25519 key for principal '{principal}' in namespace '{namespace}'"
        ));
    }
    Ok(keys)
}

fn split_signer_options(opts: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (idx, ch) in opts.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(&opts[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err("unclosed quote in allowed_signers options".to_owned());
    }
    out.push(&opts[start..]);
    Ok(out)
}

/// Verifies an OpenSSH `SSHSIG` v1 Ed25519 detached signature against `allowed_signers_text`.
/// Returns a short SHA-256 hex fingerprint of the matched signer key.
pub fn verify_sshsig_ed25519(
    message: &[u8],
    sig_pem: &str,
    allowed_signers_text: &str,
    principal: &str,
    namespace: &str,
) -> Result<String, String> {
    let authorized = parse_allowed_signers(allowed_signers_text, principal, namespace)?;
    let begin_idx = sig_pem
        .find(SSHSIG_BEGIN)
        .ok_or_else(|| "missing SSH signature BEGIN armor".to_owned())?;
    if !sig_pem[..begin_idx].trim().is_empty() {
        return Err("unexpected data before SSH signature BEGIN armor".to_owned());
    }
    let body_start = begin_idx + SSHSIG_BEGIN.len();
    let end_rel = sig_pem[body_start..]
        .find(SSHSIG_END)
        .ok_or_else(|| "missing SSH signature END armor".to_owned())?;
    let body = &sig_pem[body_start..body_start + end_rel];
    if body.contains(SSHSIG_BEGIN) {
        return Err("multiple SSH signature BEGIN armor blocks rejected".to_owned());
    }
    let after_end = &sig_pem[body_start + end_rel + SSHSIG_END.len()..];
    if !after_end.trim().is_empty() {
        return Err("unexpected trailing data after SSH signature END armor".to_owned());
    }
    let sig_blob = decode_base64_strict(body)?;

    let mut reader = WireReader::new(&sig_blob);
    let magic = reader.read_fixed::<6>()?;
    if &magic != SSHSIG_MAGIC {
        return Err("invalid SSHSIG magic header".to_owned());
    }
    let version = reader.read_u32_be()?;
    if version != SSHSIG_VERSION {
        return Err(format!("unsupported SSHSIG version {version}"));
    }
    let pubkey_blob = reader.read_string()?;
    let sig_ns_bytes = reader.read_string()?;
    let reserved = reader.read_string()?;
    let hash_alg_bytes = reader.read_string()?;
    let sig_inner = reader.read_string()?;
    reader.ensure_eof()?;

    if sig_ns_bytes.is_empty() {
        return Err("SSHSIG namespace must not be empty".to_owned());
    }
    if !reserved.is_empty() {
        return Err("SSHSIG reserved field must be empty".to_owned());
    }

    let pubkey_bytes = decode_ed25519_pubkey_blob(pubkey_blob)?;
    if !authorized.iter().any(|k| k == &pubkey_bytes) {
        return Err(format!(
            "SSHSIG signer key is not authorized for principal '{principal}' in namespace '{namespace}'"
        ));
    }
    if sig_ns_bytes != namespace.as_bytes() {
        return Err(format!(
            "SSHSIG namespace mismatch (expected '{namespace}')"
        ));
    }

    let message_hash: Vec<u8> = match hash_alg_bytes {
        b"sha512" => Sha512::digest(message).to_vec(),
        b"sha256" => Sha256::digest(message).to_vec(),
        other => {
            return Err(format!(
                "unsupported SSHSIG hash algorithm '{}'",
                String::from_utf8_lossy(other)
            ));
        }
    };

    let mut sig_reader = WireReader::new(sig_inner);
    let sig_type = sig_reader.read_string()?;
    if sig_type != b"ssh-ed25519" {
        return Err("unsupported SSHSIG signature algorithm (expected ssh-ed25519)".to_owned());
    }
    let raw_sig_slice = sig_reader.read_string()?;
    sig_reader.ensure_eof()?;
    let raw_sig_bytes: [u8; 64] = raw_sig_slice
        .try_into()
        .map_err(|_| "invalid ssh-ed25519 signature length (expected 64 bytes)".to_owned())?;

    let mut signed_payload = Vec::with_capacity(
        SSHSIG_MAGIC.len()
            + sig_ns_bytes.len()
            + reserved.len()
            + hash_alg_bytes.len()
            + message_hash.len()
            + 16,
    );
    signed_payload.extend_from_slice(SSHSIG_MAGIC);
    push_ssh_string(&mut signed_payload, sig_ns_bytes)?;
    push_ssh_string(&mut signed_payload, reserved)?;
    push_ssh_string(&mut signed_payload, hash_alg_bytes)?;
    push_ssh_string(&mut signed_payload, &message_hash)?;

    let verifying_key = parse_strict_ed25519_key(&pubkey_bytes)?;
    let signature = Signature::from_bytes(&raw_sig_bytes);
    verifying_key
        .verify_strict(&signed_payload, &signature)
        .map_err(|e| format!("SSHSIG verification failed: {e}"))?;

    let fp = sha256_hex_bytes(pubkey_blob);
    Ok(format!("sha256:{}", &fp[..16]))
}

pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", not(target_env = "musl")))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
}

pub fn detect_install_origin_from(exe_path: &Path) -> InstallOrigin {
    let resolved = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    let norm = resolved.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();

    if lower.contains("/cellar/sharbh-alpha/") {
        return InstallOrigin::HomebrewFormula {
            formula: "sharbh-alpha".to_owned(),
        };
    }
    if lower.contains("/cellar/sharbh/") {
        return InstallOrigin::HomebrewFormula {
            formula: "sharbh".to_owned(),
        };
    }
    if lower.contains(".app/contents/macos/") {
        return InstallOrigin::MacOsAppBundle;
    }
    if lower.contains("/scoop/apps/sharbh") {
        return InstallOrigin::Scoop;
    }
    if lower.contains("/.cargo/bin/") {
        return InstallOrigin::Cargo;
    }
    if let Some(parent) = resolved.parent() {
        let is_system_bin = norm.starts_with("/usr/bin/") || norm.starts_with("/usr/local/bin/");
        if is_system_bin
            && (parent
                .parent()
                .is_some_and(|p| p.join("libexec/sharbh/srxd").is_file())
                || Path::new("/usr/share/doc/sharbh").is_dir())
        {
            return InstallOrigin::SystemPackage;
        }
        if parent.file_name().is_some_and(|n| n == "bin")
            && let Some(prefix) = parent.parent()
            && prefix.join("libexec/sharbh").is_dir()
        {
            return InstallOrigin::Standalone {
                prefix: prefix.to_path_buf(),
                unix_libexec: true,
            };
        }
        return InstallOrigin::Standalone {
            prefix: parent.to_path_buf(),
            unix_libexec: false,
        };
    }
    InstallOrigin::Standalone {
        prefix: resolved,
        unix_libexec: false,
    }
}

pub fn managed_upgrade_hint(origin: &InstallOrigin) -> Option<String> {
    match origin {
        InstallOrigin::HomebrewFormula { formula } => Some(format!(
            "brew update && brew upgrade SharbhDev/tap/{formula}"
        )),
        InstallOrigin::MacOsAppBundle => {
            Some("brew upgrade --cask SharbhDev/tap/sharbh".to_owned())
        }
        InstallOrigin::Scoop => Some("scoop update sharbh".to_owned()),
        InstallOrigin::SystemPackage => {
            Some("Use your OS package manager (apt, dnf, or pacman) to upgrade sharbh.".to_owned())
        }
        InstallOrigin::Cargo => Some("cargo binstall srx  # or: cargo install srx".to_owned()),
        InstallOrigin::Standalone { .. } => None,
    }
}

fn parse_sha256sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, [' ', '\t']);
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            return Err("malformed SHA256SUMS line".to_owned());
        };
        let name = rest.trim_start().trim_start_matches('*');
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid SHA-256 hash '{hash}' in SHA256SUMS"));
        }
        if name.is_empty()
            || (name.starts_with('.') && name != ".SRCINFO")
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || has_control_or_bidi(name)
        {
            return Err(format!("unsafe filename '{name}' in SHA256SUMS"));
        }
        if map
            .insert(name.to_owned(), hash.to_ascii_lowercase())
            .is_some()
        {
            return Err(format!("duplicate filename '{name}' in SHA256SUMS"));
        }
    }
    Ok(map)
}

fn parse_feed_and_select_artifact(
    feed_text: &str,
    sums: &BTreeMap<String, String>,
    target: &str,
) -> Result<(String, ArtifactRef), String> {
    let val: serde_json::Value =
        serde_json::from_str(feed_text).map_err(|e| format!("invalid release feed JSON: {e}"))?;
    let schema = val
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if schema != 1 {
        return Err(format!("unsupported release feed schema_version {schema}"));
    }
    let version = val
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "release feed missing version".to_owned())?;
    let tag = val
        .get("tag")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "release feed missing tag".to_owned())?;
    if !tag_matches_version(tag, version) {
        return Err(format!(
            "release feed tag '{tag}' does not match version '{version}'"
        ));
    }
    let _ = SemVer::parse(version)?;

    let artifacts = val
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "release feed missing artifacts array".to_owned())?;
    let preferred_ext = if target.contains("windows") {
        ".zip"
    } else {
        ".tar.gz"
    };

    let mut chosen: Option<ArtifactRef> = None;
    for entry in artifacts {
        let entry_target = entry
            .get("target")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let kind = entry
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let filename = entry
            .get("filename")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if entry_target != target || kind != "cli-archive" {
            continue;
        }
        if filename.is_empty()
            || filename.starts_with('.')
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
            || has_control_or_bidi(filename)
        {
            return Err(format!("unsafe artifact filename '{filename}' in feed"));
        }
        let sha256 = entry
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let bytes = entry
            .get("bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if bytes > MAX_ARCHIVE_BYTES {
            return Err(format!(
                "artifact '{filename}' exceeds max archive size ({MAX_ARCHIVE_BYTES} bytes)"
            ));
        }
        let url = entry
            .get("url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        validate_download_url(url)?;
        let expected_url = format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/{filename}");
        if url != expected_url {
            return Err(format!(
                "artifact URL '{url}' does not match expected release path '{expected_url}'"
            ));
        }
        let candidate = ArtifactRef {
            filename: filename.to_owned(),
            target: entry_target.to_owned(),
            bytes,
            sha256,
            url: url.to_owned(),
        };
        if filename.ends_with(preferred_ext) {
            chosen = Some(candidate);
            break;
        }
        if chosen.is_none() {
            chosen = Some(candidate);
        }
    }

    let artifact = chosen.ok_or_else(|| {
        format!("release feed v{version} has no cli-archive artifact for target '{target}'")
    })?;
    let expected_sum = sums
        .get(&artifact.filename)
        .ok_or_else(|| format!("'{}' missing from verified SHA256SUMS", artifact.filename))?;
    if expected_sum != &artifact.sha256 {
        return Err(format!(
            "SHA-256 mismatch between feed and SHA256SUMS for '{}'",
            artifact.filename
        ));
    }
    Ok((version.to_owned(), artifact))
}

fn find_feed_file_in_dir(dir: &Path, channel: &str) -> Result<PathBuf, String> {
    let channel_path = dir.join(format!("channel-{channel}.json"));
    if channel_path.is_file() {
        return Ok(channel_path);
    }
    let mut matches = Vec::new();
    for entry in fs::read_dir(dir)
        .map_err(|e| format!("cannot read '{}': {e}", dir.display()))?
        .flatten()
    {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.starts_with("release-v")
            && name.ends_with(".json")
            && p.is_file()
        {
            matches.push(p);
        }
    }
    matches.sort();
    matches.pop().ok_or_else(|| {
        format!(
            "no channel-{channel}.json or release-v*.json in '{}'",
            dir.display()
        )
    })
}

fn resolve_online_tag(channel: &str) -> Result<String, String> {
    let mut gh_cmd = Command::new("gh");
    gh_cmd.args([
        "release",
        "list",
        "--repo",
        "SharbhDev/sharbh",
        "--limit",
        "30",
        "--json",
        "tagName,isPrerelease,isDraft",
    ]);
    if let Ok(out) = run_command_bounded(
        &mut gh_cmd,
        RELEASE_QUERY_TIMEOUT,
        MAX_RELEASE_QUERY_BYTES,
        MAX_SUBPROCESS_LOG_BYTES,
    ) && out.status.success()
        && !out.stdout_truncated
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        && let Some(items) = val.as_array()
    {
        for item in items {
            if item
                .get("isDraft")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            let tag = item
                .get("tagName")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if tag_matches_channel(tag, channel) {
                return Ok(tag.to_owned());
            }
        }
    }
    let mut curl_cmd = Command::new("curl");
    curl_cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--max-time",
        "30",
        "--max-filesize",
        "2097152",
        "-H",
        "Accept: application/vnd.github+json",
        RELEASES_API_URL,
    ]);
    let out = run_command_bounded(
        &mut curl_cmd,
        RELEASE_QUERY_TIMEOUT,
        MAX_RELEASE_QUERY_BYTES,
        MAX_SUBPROCESS_LOG_BYTES,
    )
    .map_err(|e| format!("failed to query GitHub releases via curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "failed to query GitHub releases: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if out.stdout_truncated {
        return Err(format!(
            "GitHub releases response exceeded {MAX_RELEASE_QUERY_BYTES} bytes"
        ));
    }
    let items: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid GitHub releases JSON: {e}"))?;
    for item in items.as_array().into_iter().flatten() {
        if item
            .get("draft")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let tag = item
            .get("tag_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if tag_matches_channel(tag, channel) {
            return Ok(tag.to_owned());
        }
    }
    Err(format!(
        "no published release found for channel '{channel}'"
    ))
}

fn tag_matches_version(tag: &str, version: &str) -> bool {
    let base = format!("v{version}");
    if tag == base {
        return true;
    }
    let prefix = format!("{base}-r");
    tag.strip_prefix(&prefix)
        .is_some_and(|rest| parse_num(rest, tag).is_ok_and(|n| n >= 1))
}

fn tag_matches_channel(tag: &str, channel: &str) -> bool {
    let Ok(ver) = SemVer::parse(tag) else {
        return false;
    };
    ver.default_channel() == channel
}

fn validate_download_url(url: &str) -> Result<(), String> {
    if !url.starts_with(ALLOWED_DOWNLOAD_PREFIX)
        || url.len() > MAX_DOWNLOAD_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || is_unsafe_path_char(c))
        || url.contains(['@', '?', '#', '\\', '%'])
        || url.contains("..")
    {
        return Err(format!("refusing download from untrusted URL '{url}'"));
    }
    Ok(())
}

fn download_https_file(url: &str, dst: &Path) -> Result<(), String> {
    validate_download_url(url)?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--max-time",
        "120",
        "--max-filesize",
        "268435456",
        "-o",
    ])
    .arg(dst)
    .arg("--")
    .arg(url);
    let out = run_command_bounded(
        &mut cmd,
        DOWNLOAD_TIMEOUT,
        MAX_SUBPROCESS_LOG_BYTES,
        MAX_SUBPROCESS_LOG_BYTES,
    )
    .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("download failed for '{url}'"));
    }
    Ok(())
}

fn has_windows_drive_prefix(entry: &str) -> bool {
    let bytes = entry.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_tar_listing_safe(listing: &str) -> Result<(), String> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "archive listing exceeds maximum entry cap ({MAX_ARCHIVE_ENTRIES})"
            ));
        }
        if entry.starts_with('/')
            || entry.starts_with('\\')
            || has_windows_drive_prefix(entry)
            || has_control_or_bidi(entry)
        {
            return Err(format!("unsafe tar entry '{entry}'"));
        }
        if entry.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(format!("tar entry escapes root: '{entry}'"));
        }
    }
    Ok(())
}

fn create_private_dir_exclusive(dir: &Path, label: &str) -> Result<(), String> {
    #[cfg(unix)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("cannot create {label} '{}': {e}", dir.display()))
}

fn verify_staged_tree_safe(root: &Path) -> Result<(), String> {
    verify_staged_dir_recursive(root, 0)
}

fn verify_staged_dir_recursive(dir: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_STAGED_DEPTH {
        return Err("staged archive exceeds maximum directory depth".to_owned());
    }
    for entry in
        fs::read_dir(dir).map_err(|e| format!("cannot scan staged dir '{}': {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("staged dir entry error: {e}"))?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            return Err("staged archive contains non-UTF-8 filename".to_owned());
        };
        if name_str.is_empty()
            || name_str == "."
            || name_str == ".."
            || name_str.contains(['/', '\\'])
            || has_control_or_bidi(name_str)
        {
            return Err(format!(
                "staged archive contains unsafe filename '{name_str}'"
            ));
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat staged entry '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "staged archive forbids symlink '{}'",
                path.display()
            ));
        }
        if meta.file_type().is_dir() {
            verify_staged_dir_recursive(&path, depth + 1)?;
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "staged archive forbids non-regular entry '{}'",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() > 1 {
                return Err(format!(
                    "staged archive forbids hardlink '{}'",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn extract_archive(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    validate_update_path(archive, "archive")?;
    let meta = fs::symlink_metadata(archive)
        .map_err(|e| format!("cannot stat archive '{}': {e}", archive.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("archive must be a regular non-symlink file".to_owned());
    }
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name.starts_with('-') || archive.to_string_lossy().starts_with('-') {
        return Err("archive path must not start with '-'".to_owned());
    }
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let mut list_cmd = Command::new("tar");
        list_cmd.args(["-tzf"]).arg(archive);
        let list = run_command_bounded(
            &mut list_cmd,
            ARCHIVE_LIST_TIMEOUT,
            MAX_ARCHIVE_LIST_BYTES,
            MAX_SUBPROCESS_LOG_BYTES,
        )
        .map_err(|e| format!("tar -tzf failed: {e}"))?;
        if !list.status.success() {
            return Err("tar -tzf exited non-zero".to_owned());
        }
        if list.stdout_truncated {
            return Err(format!(
                "tar -tzf listing exceeded {MAX_ARCHIVE_LIST_BYTES} bytes"
            ));
        }
        let listing = std::str::from_utf8(&list.stdout)
            .map_err(|_| "archive listing contains invalid UTF-8".to_owned())?;
        validate_tar_listing_safe(listing)?;
        let mut extract_cmd = Command::new("tar");
        extract_cmd
            .args(["-xzf"])
            .arg(archive)
            .arg("-C")
            .arg(dst_dir);
        let extract = run_command_bounded(
            &mut extract_cmd,
            ARCHIVE_EXTRACT_TIMEOUT,
            MAX_SUBPROCESS_LOG_BYTES,
            MAX_SUBPROCESS_LOG_BYTES,
        )
        .map_err(|e| format!("tar -xzf failed: {e}"))?;
        if !extract.status.success() {
            return Err("tar -xzf exited non-zero".to_owned());
        }
        Ok(())
    } else if name.ends_with(".tar.zst") {
        let mut list_cmd = Command::new("tar");
        list_cmd.args(["--zstd", "-tf"]).arg(archive);
        let list = run_command_bounded(
            &mut list_cmd,
            ARCHIVE_LIST_TIMEOUT,
            MAX_ARCHIVE_LIST_BYTES,
            MAX_SUBPROCESS_LOG_BYTES,
        )
        .map_err(|e| format!("tar --zstd -tf failed: {e}"))?;
        if !list.status.success() {
            return Err("tar --zstd -tf exited non-zero".to_owned());
        }
        if list.stdout_truncated {
            return Err(format!(
                "tar --zstd -tf listing exceeded {MAX_ARCHIVE_LIST_BYTES} bytes"
            ));
        }
        let listing = std::str::from_utf8(&list.stdout)
            .map_err(|_| "archive listing contains invalid UTF-8".to_owned())?;
        validate_tar_listing_safe(listing)?;
        let mut extract_cmd = Command::new("tar");
        extract_cmd
            .args(["--zstd", "-xf"])
            .arg(archive)
            .arg("-C")
            .arg(dst_dir);
        let extract = run_command_bounded(
            &mut extract_cmd,
            ARCHIVE_EXTRACT_TIMEOUT,
            MAX_SUBPROCESS_LOG_BYTES,
            MAX_SUBPROCESS_LOG_BYTES,
        )
        .map_err(|e| format!("tar --zstd -xf failed: {e}"))?;
        if !extract.status.success() {
            return Err("tar --zstd -xf exited non-zero".to_owned());
        }
        Ok(())
    } else if name.ends_with(".zip") {
        #[cfg(unix)]
        {
            let mut list_cmd = Command::new("unzip");
            list_cmd.args(["-Z1"]).arg(archive);
            let list = run_command_bounded(
                &mut list_cmd,
                ARCHIVE_LIST_TIMEOUT,
                MAX_ARCHIVE_LIST_BYTES,
                MAX_SUBPROCESS_LOG_BYTES,
            )
            .map_err(|e| format!("unzip -Z1 failed: {e}"))?;
            if !list.status.success() {
                return Err("unzip -Z1 exited non-zero".to_owned());
            }
            if list.stdout_truncated {
                return Err(format!(
                    "unzip -Z1 listing exceeded {MAX_ARCHIVE_LIST_BYTES} bytes"
                ));
            }
            let listing = std::str::from_utf8(&list.stdout)
                .map_err(|_| "archive listing contains invalid UTF-8".to_owned())?;
            validate_tar_listing_safe(listing)?;
            let mut extract_cmd = Command::new("unzip");
            extract_cmd.args(["-q"]).arg(archive).arg("-d").arg(dst_dir);
            let extract = run_command_bounded(
                &mut extract_cmd,
                ARCHIVE_EXTRACT_TIMEOUT,
                MAX_SUBPROCESS_LOG_BYTES,
                MAX_SUBPROCESS_LOG_BYTES,
            )
            .map_err(|e| format!("unzip failed: {e}"))?;
            if !extract.status.success() {
                return Err("unzip exited non-zero".to_owned());
            }
        }
        #[cfg(windows)]
        {
            let src = archive.to_string_lossy().replace('\'', "''");
            let dst = dst_dir.to_string_lossy().replace('\'', "''");
            let script =
                format!("Expand-Archive -LiteralPath '{src}' -DestinationPath '{dst}' -Force");
            let mut extract_cmd = Command::new("powershell");
            extract_cmd.args(["-NoProfile", "-Command", &script]);
            let extract = run_command_bounded(
                &mut extract_cmd,
                ARCHIVE_EXTRACT_TIMEOUT,
                MAX_SUBPROCESS_LOG_BYTES,
                MAX_SUBPROCESS_LOG_BYTES,
            )
            .map_err(|e| format!("Expand-Archive failed: {e}"))?;
            if !extract.status.success() {
                return Err("Expand-Archive exited non-zero".to_owned());
            }
        }
        Ok(())
    } else {
        Err(format!(
            "unsupported archive format '{}'",
            archive.display()
        ))
    }
}

fn apply_standalone_archive(
    archive: &Path,
    expected_sha256: &str,
    prefix: &Path,
    unix_libexec: bool,
) -> Result<(), String> {
    let actual_sha = sha256_hex_file(archive)?;
    if actual_sha != expected_sha256 {
        return Err(format!(
            "archive SHA-256 verification failed: expected {expected_sha256}, got {actual_sha}"
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(prefix)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "install prefix '{}' must be a regular non-symlink directory",
            prefix.display()
        ));
    }
    fs::create_dir_all(prefix)
        .map_err(|e| format!("cannot create prefix '{}': {e}", prefix.display()))?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = prefix.join(format!(".sharbh-staging-{pid}-{nanos}"));
    create_private_dir_exclusive(&staging, "staging")?;

    let res = (|| -> Result<(), String> {
        extract_archive(archive, &staging)?;
        verify_staged_tree_safe(&staging)?;
        let staged_srx = if unix_libexec || staging.join("bin/srx").is_file() {
            staging.join("bin/srx")
        } else {
            staging.join(srx_sys::platform_bin_name("srx"))
        };
        if !staged_srx.is_file() {
            return Err("staged archive is missing 'srx' executable".to_owned());
        }
        let mut smoke_cmd = Command::new(&staged_srx);
        smoke_cmd.arg("--version");
        let smoke = run_command_bounded(
            &mut smoke_cmd,
            SMOKE_VERSION_TIMEOUT,
            MAX_SUBPROCESS_LOG_BYTES,
            MAX_SUBPROCESS_LOG_BYTES,
        )
        .map_err(|e| format!("failed to run staged srx --version: {e}"))?;
        if !smoke.status.success() {
            return Err("staged srx --version exited non-zero".to_owned());
        }

        if unix_libexec || staging.join("libexec/sharbh").is_dir() {
            let bin_dir = prefix.join("bin");
            let libexec_parent = prefix.join("libexec");
            let libexec_dst = libexec_parent.join("sharbh");
            let libexec_bak = libexec_parent.join(format!(".sharbh-old-{pid}-{nanos}"));
            for p in [&bin_dir, &libexec_parent, &libexec_dst] {
                if let Ok(m) = fs::symlink_metadata(p)
                    && m.file_type().is_symlink()
                {
                    return Err(format!("refusing to follow symlink '{}'", p.display()));
                }
            }
            fs::create_dir_all(&bin_dir)
                .map_err(|e| format!("cannot create '{}': {e}", bin_dir.display()))?;
            fs::create_dir_all(&libexec_parent)
                .map_err(|e| format!("cannot create '{}': {e}", libexec_parent.display()))?;

            let staged_libexec = staging.join("libexec/sharbh");
            if !staged_libexec.is_dir() {
                return Err("staged Unix archive is missing 'libexec/sharbh'".to_owned());
            }
            let had_old = libexec_dst.exists();
            if had_old {
                fs::rename(&libexec_dst, &libexec_bak)
                    .map_err(|e| format!("cannot back up '{}': {e}", libexec_dst.display()))?;
            }
            if let Err(e) = fs::rename(&staged_libexec, &libexec_dst) {
                if had_old {
                    let _ = fs::rename(&libexec_bak, &libexec_dst);
                }
                return Err(format!("cannot swap '{}': {e}", libexec_dst.display()));
            }
            let srx_dst = bin_dir.join("srx");
            if let Ok(m) = fs::symlink_metadata(&srx_dst)
                && m.file_type().is_symlink()
            {
                let _ = fs::remove_dir_all(&libexec_dst);
                if had_old {
                    let _ = fs::rename(&libexec_bak, &libexec_dst);
                }
                return Err(format!(
                    "refusing to overwrite symlink '{}'",
                    srx_dst.display()
                ));
            }
            if let Err(e) = fs::rename(&staged_srx, &srx_dst) {
                let _ = fs::remove_dir_all(&libexec_dst);
                if had_old {
                    let _ = fs::rename(&libexec_bak, &libexec_dst);
                }
                return Err(format!("cannot swap '{}': {e}", srx_dst.display()));
            }
            if had_old {
                let _ = fs::remove_dir_all(&libexec_bak);
            }
        } else {
            let mut moved: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
            for entry in fs::read_dir(&staging)
                .map_err(|e| format!("cannot read staging '{}': {e}", staging.display()))?
                .flatten()
            {
                let src = entry.path();
                let Ok(meta) = fs::symlink_metadata(&src) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let name = entry.file_name();
                let dst = prefix.join(&name);
                if let Ok(m) = fs::symlink_metadata(&dst)
                    && m.file_type().is_symlink()
                {
                    return Err(format!("refusing to overwrite symlink '{}'", dst.display()));
                }
                let bak = prefix.join(format!("{}.old", name.to_string_lossy()));
                let had_old = dst.exists();
                if had_old {
                    if let Ok(bm) = fs::symlink_metadata(&bak) {
                        if bm.file_type().is_symlink() || !bm.file_type().is_file() {
                            return Err(format!(
                                "refusing to remove non-regular backup '{}'",
                                bak.display()
                            ));
                        }
                        let _ = fs::remove_file(&bak);
                    }
                    if let Err(e) = fs::rename(&dst, &bak) {
                        for (m_dst, m_bak, m_had) in moved.into_iter().rev() {
                            let _ = fs::remove_file(&m_dst);
                            if m_had {
                                let _ = fs::rename(&m_bak, &m_dst);
                            }
                        }
                        return Err(format!("cannot move aside '{}': {e}", dst.display()));
                    }
                }
                if let Err(e) = fs::rename(&src, &dst) {
                    if had_old {
                        let _ = fs::rename(&bak, &dst);
                    }
                    for (m_dst, m_bak, m_had) in moved.into_iter().rev() {
                        let _ = fs::remove_file(&m_dst);
                        if m_had {
                            let _ = fs::rename(&m_bak, &m_dst);
                        }
                    }
                    return Err(format!("cannot install '{}': {e}", dst.display()));
                }
                moved.push((dst, bak, had_old));
            }
            for (_, bak, had_old) in moved {
                if had_old {
                    let _ = fs::remove_file(&bak);
                }
            }
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&staging);
    res
}

pub fn cmd_update(args: UpdateArgs) -> Result<ExitCode, String> {
    let current_raw = env!("CARGO_PKG_VERSION");
    let current_ver = SemVer::parse(current_raw)?;
    let channel = match args.channel.as_deref() {
        Some(c) => match c.trim().to_ascii_lowercase().as_str() {
            "stable" => "stable".to_owned(),
            "alpha" => "alpha".to_owned(),
            "beta" => "beta".to_owned(),
            "rc" => "rc".to_owned(),
            other => {
                return Err(format!(
                    "unsupported channel '{other}' (use stable, alpha, beta, or rc)"
                ));
            }
        },
        None => current_ver.default_channel().to_owned(),
    };
    let target = current_target_triple().to_owned();
    let origin = match args.install_prefix.as_ref() {
        Some(prefix) => {
            validate_update_path(prefix, "--install-prefix")?;
            InstallOrigin::Standalone {
                prefix: prefix.clone(),
                unix_libexec: !cfg!(windows),
            }
        }
        None => std::env::current_exe()
            .ok()
            .map(|p| detect_install_origin_from(&p))
            .unwrap_or_else(|| InstallOrigin::Standalone {
                prefix: PathBuf::from("."),
                unix_libexec: !cfg!(windows),
            }),
    };
    let managed_hint = managed_upgrade_hint(&origin);

    let allowed_signers = match args.signers.as_ref() {
        Some(path) => {
            validate_update_path(path, "--signers")?;
            let bytes = read_regular_capped(path, MAX_SIGNERS_BYTES)?;
            String::from_utf8(bytes)
                .map_err(|e| format!("allowed_signers '{}' is not UTF-8: {e}", path.display()))?
        }
        None => DEFAULT_ALLOWED_SIGNERS.to_owned(),
    };

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut temp_dl_dir: Option<PathBuf> = None;

    let (work_dir, feed_path) = match args.from_dir.as_ref() {
        Some(dir) => {
            validate_update_path(dir, "--from-dir")?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|e| format!("cannot stat --from-dir '{}': {e}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "--from-dir '{}' must be a regular non-symlink directory",
                    dir.display()
                ));
            }
            let feed = find_feed_file_in_dir(dir, &channel)?;
            (dir.clone(), feed)
        }
        None => {
            let tag = resolve_online_tag(&channel)?;
            let dir = std::env::temp_dir().join(format!("srx-update-{pid}-{nanos}"));
            create_private_dir_exclusive(&dir, "temp download dir")?;
            temp_dl_dir = Some(dir.clone());
            let sums_dst = dir.join("SHA256SUMS");
            let sig_dst = dir.join("SHA256SUMS.sig");
            let feed_name = format!("channel-{channel}.json");
            let feed_dst = dir.join(&feed_name);
            download_https_file(
                &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/SHA256SUMS"),
                &sums_dst,
            )?;
            download_https_file(
                &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/SHA256SUMS.sig"),
                &sig_dst,
            )?;
            download_https_file(
                &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/{feed_name}"),
                &feed_dst,
            )?;
            (dir, feed_dst)
        }
    };

    let result = (|| -> Result<UpdateReport, String> {
        let sums_bytes = read_regular_capped(&work_dir.join("SHA256SUMS"), MAX_SUMS_BYTES)?;
        let sig_bytes = read_regular_capped(&work_dir.join("SHA256SUMS.sig"), MAX_SIG_BYTES)?;
        let sig_pem = String::from_utf8(sig_bytes)
            .map_err(|e| format!("SHA256SUMS.sig is not UTF-8: {e}"))?;
        let verified_signer = verify_sshsig_ed25519(
            &sums_bytes,
            &sig_pem,
            &allowed_signers,
            DEFAULT_PRINCIPAL,
            DEFAULT_NAMESPACE,
        )?;
        let sums_text =
            String::from_utf8(sums_bytes).map_err(|e| format!("SHA256SUMS is not UTF-8: {e}"))?;
        let sums = parse_sha256sums(&sums_text)?;

        let feed_name = feed_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "invalid feed filename".to_owned())?;
        let feed_bytes = read_regular_capped(&feed_path, MAX_MANIFEST_BYTES)?;
        let expected_feed_sha = sums
            .get(feed_name)
            .ok_or_else(|| format!("'{feed_name}' missing from verified SHA256SUMS"))?;
        let actual_feed_sha = sha256_hex_bytes(&feed_bytes);
        if &actual_feed_sha != expected_feed_sha {
            return Err(format!("SHA-256 mismatch for '{feed_name}'"));
        }
        let feed_text =
            String::from_utf8(feed_bytes).map_err(|e| format!("feed JSON is not UTF-8: {e}"))?;
        let (latest_raw, artifact) = parse_feed_and_select_artifact(&feed_text, &sums, &target)?;
        let latest_ver = SemVer::parse(&latest_raw)?;
        let update_available = is_newer(&latest_ver, &current_ver);

        let mut applied = false;
        if update_available
            && !args.check
            && args.yes
            && let InstallOrigin::Standalone {
                ref prefix,
                unix_libexec,
            } = origin
        {
            let archive_path = if args.from_dir.is_some() {
                work_dir.join(&artifact.filename)
            } else {
                let dst = work_dir.join(&artifact.filename);
                download_https_file(&artifact.url, &dst)?;
                dst
            };
            apply_standalone_archive(&archive_path, &artifact.sha256, prefix, unix_libexec)?;
            applied = true;
        }

        Ok(UpdateReport {
            current_version: current_raw.to_owned(),
            latest_version: latest_raw,
            channel: channel.clone(),
            target: target.clone(),
            origin: origin.clone(),
            update_available,
            applied,
            verified_signer,
            managed_hint: managed_hint.clone(),
            artifact,
        })
    })();

    if let Some(dir) = temp_dl_dir {
        let _ = fs::remove_dir_all(&dir);
    }

    let report = result?;
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("cannot serialize update report: {e}"))?;
        println!("{json}");
    } else if report.applied {
        println!(
            "Updated Sharbh: {} -> {} (signer {}).",
            sanitize_terminal_text(&report.current_version),
            sanitize_terminal_text(&report.latest_version),
            sanitize_terminal_text(&report.verified_signer)
        );
        println!("If srxd is running, restart it with: srx daemon stop && srx daemon start");
    } else if report.update_available {
        println!(
            "Update available ({} channel): {} -> {} (verified signer {}).",
            sanitize_terminal_text(&report.channel),
            sanitize_terminal_text(&report.current_version),
            sanitize_terminal_text(&report.latest_version),
            sanitize_terminal_text(&report.verified_signer)
        );
        if let Some(hint) = report.managed_hint {
            println!(
                "Install is managed externally. Upgrade with: {}",
                sanitize_terminal_text(&hint)
            );
        } else if args.check || !args.yes {
            println!("Run `srx update --yes` to apply the verified standalone update.");
        }
    } else {
        println!(
            "Sharbh {} is up to date on channel '{}' (verified signer {}).",
            sanitize_terminal_text(&report.current_version),
            sanitize_terminal_text(&report.channel),
            sanitize_terminal_text(&report.verified_signer)
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-update-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    #[test]
    fn semver_ordering_handles_prereleases_and_stable() {
        let ordered = [
            "0.0.1-r1",
            "0.0.1-r2",
            "0.0.1-alpha.1",
            "0.0.1",
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
        ];
        for pair in ordered.windows(2) {
            let a = SemVer::parse(pair[0]).unwrap_or_else(|e| panic!("parse {}: {e}", pair[0]));
            let b = SemVer::parse(pair[1]).unwrap_or_else(|e| panic!("parse {}: {e}", pair[1]));
            assert!(is_newer(&b, &a), "expected {} > {}", pair[1], pair[0]);
            assert!(!is_newer(&a, &b));
        }
    }

    #[test]
    fn checkpoint_tags_parse_order_and_match_alpha_channel() {
        assert!(tag_matches_channel("v0.0.1-r2", "alpha"));
        assert!(!tag_matches_channel("v0.0.1-r2", "stable"));
        assert!(SemVer::parse("v0.0.1-r0").is_err());
        assert!(SemVer::parse("v0.0.1-r01").is_err());
        assert!(tag_matches_version("v0.0.1-r2", "0.0.1"));
        assert!(tag_matches_version("v0.0.1", "0.0.1"));
        assert!(!tag_matches_version("v0.0.2-r1", "0.0.1"));
        assert!(!tag_matches_version("v0.0.1-r0", "0.0.1"));

        let ok_sums = format!("{}  .SRCINFO\n", "a".repeat(64));
        assert!(parse_sha256sums(&ok_sums).is_ok());
        for bad in [".env", ".evil", ".."] {
            let bad_sums = format!("{}  {bad}\n", "a".repeat(64));
            assert!(parse_sha256sums(&bad_sums).is_err());
        }
    }

    #[test]
    fn detect_install_origin_covers_all_managers_and_layouts() {
        assert_eq!(
            detect_install_origin_from(Path::new("/opt/homebrew/Cellar/sharbh/0.1.0/bin/srx")),
            InstallOrigin::HomebrewFormula {
                formula: "sharbh".to_owned()
            }
        );
        assert_eq!(
            detect_install_origin_from(Path::new(
                "/opt/homebrew/Cellar/sharbh-alpha/0.1.0-alpha.1/bin/srx"
            )),
            InstallOrigin::HomebrewFormula {
                formula: "sharbh-alpha".to_owned()
            }
        );
        assert_eq!(
            detect_install_origin_from(Path::new("/Applications/Sharbh.app/Contents/MacOS/srx")),
            InstallOrigin::MacOsAppBundle
        );
        assert_eq!(
            detect_install_origin_from(Path::new(
                "C:\\Users\\dev\\scoop\\apps\\sharbh\\current\\srx.exe"
            )),
            InstallOrigin::Scoop
        );
        assert_eq!(
            detect_install_origin_from(Path::new("/home/dev/.cargo/bin/srx")),
            InstallOrigin::Cargo
        );
        let dir = tmp_dir("origin-split");
        fs::create_dir_all(dir.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
        fs::create_dir_all(dir.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
        let exe = dir.join("bin/srx");
        fs::write(&exe, b"bin").unwrap_or_else(|e| panic!("write exe: {e}"));
        let origin = detect_install_origin_from(&exe);
        assert!(matches!(
            origin,
            InstallOrigin::Standalone {
                unix_libexec: true,
                ..
            }
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn pure_rust_sshsig_verifier_matches_openssh_and_fails_closed() {
        let dir = tmp_dir("sshsig");
        let key_path = dir.join("id_ed25519");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen keygen: {e}"));
        assert!(status.success());

        let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
            .unwrap_or_else(|e| panic!("read pub: {e}"))
            .trim()
            .to_owned();
        let allowed = format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n");

        let msg_path = dir.join("SHA256SUMS");
        let msg =
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  sharbh.tar.gz\n";
        fs::write(&msg_path, msg).unwrap_or_else(|e| panic!("write msg: {e}"));
        let sign = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "file"])
            .arg(&msg_path)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen sign: {e}"));
        assert!(sign.success());
        let sig_pem = fs::read_to_string(dir.join("SHA256SUMS.sig"))
            .unwrap_or_else(|e| panic!("read sig: {e}"));

        let fp = verify_sshsig_ed25519(msg, &sig_pem, &allowed, "sarvex@sharbh", "file")
            .unwrap_or_else(|e| panic!("verify_sshsig_ed25519 ok: {e}"));
        assert!(fp.starts_with("sha256:"));

        assert!(
            verify_sshsig_ed25519(b"tampered", &sig_pem, &allowed, "sarvex@sharbh", "file")
                .is_err()
        );
        assert!(verify_sshsig_ed25519(msg, &sig_pem, &allowed, "sarvex@sharbh", "git").is_err());
        assert!(verify_sshsig_ed25519(msg, &sig_pem, &allowed, "other@sharbh", "file").is_err());
        assert!(
            verify_sshsig_ed25519(msg, "not a pem", &allowed, "sarvex@sharbh", "file").is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn offline_update_verifies_sshsig_and_swaps_standalone_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmp_dir("offline-swap");
        let rel_dir = dir.join("rel");
        let stage = dir.join("stage");
        let prefix = dir.join("install");
        fs::create_dir_all(&rel_dir).unwrap_or_else(|e| panic!("mkdir rel: {e}"));
        fs::create_dir_all(stage.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
        fs::create_dir_all(stage.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
        fs::create_dir_all(prefix.join("bin")).unwrap_or_else(|e| panic!("mkdir prefix bin: {e}"));
        fs::create_dir_all(prefix.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir prefix libexec: {e}"));

        fs::write(prefix.join("bin/srx"), b"#!/bin/sh\necho old\n")
            .unwrap_or_else(|e| panic!("write old srx: {e}"));
        fs::write(
            prefix.join("libexec/sharbh/srxd"),
            b"#!/bin/sh\necho old-d\n",
        )
        .unwrap_or_else(|e| panic!("write old srxd: {e}"));

        let new_srx = stage.join("bin/srx");
        let new_srxd = stage.join("libexec/sharbh/srxd");
        fs::write(&new_srx, b"#!/bin/sh\necho 'srx 9.9.9'\n")
            .unwrap_or_else(|e| panic!("write new srx: {e}"));
        fs::write(&new_srxd, b"#!/bin/sh\necho 'srxd 9.9.9'\n")
            .unwrap_or_else(|e| panic!("write new srxd: {e}"));
        fs::set_permissions(&new_srx, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod new srx: {e}"));
        fs::set_permissions(&new_srxd, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod new srxd: {e}"));

        let target = current_target_triple();
        let archive_name = format!("sharbh-cli-v9.9.9-{target}.tar.gz");
        let archive_path = rel_dir.join(&archive_name);
        let tar_status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive_path)
            .args(["-C"])
            .arg(&stage)
            .args(["bin", "libexec"])
            .status()
            .unwrap_or_else(|e| panic!("tar -czf: {e}"));
        assert!(tar_status.success());

        let archive_sha = sha256_hex_file(&archive_path).unwrap_or_else(|e| panic!("sha256: {e}"));
        let feed_name = "channel-stable.json";
        let feed_body = format!(
            "{{\"schema_version\":1,\"version\":\"9.9.9\",\"tag\":\"v9.9.9\",\"channel\":\"stable\",\"published_at\":\"2026-12-23\",\"artifacts\":[{{\"os\":\"macOS\",\"arch\":\"aarch64\",\"kind\":\"cli-archive\",\"target\":\"{target}\",\"filename\":\"{archive_name}\",\"bytes\":100,\"sha256\":\"{archive_sha}\",\"url\":\"{ALLOWED_DOWNLOAD_PREFIX}v9.9.9/{archive_name}\"}}]}}\n"
        );
        let feed_path = rel_dir.join(feed_name);
        fs::write(&feed_path, &feed_body).unwrap_or_else(|e| panic!("write feed: {e}"));
        let feed_sha = sha256_hex_bytes(feed_body.as_bytes());
        let sums_body = format!("{archive_sha}  {archive_name}\n{feed_sha}  {feed_name}\n");
        let sums_path = rel_dir.join("SHA256SUMS");
        fs::write(&sums_path, &sums_body).unwrap_or_else(|e| panic!("write sums: {e}"));

        let key_path = dir.join("id_ed25519");
        let keygen = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap_or_else(|e| panic!("keygen: {e}"));
        assert!(keygen.success());
        let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
            .unwrap_or_else(|e| panic!("read pub: {e}"))
            .trim()
            .to_owned();
        let signers_path = dir.join("allowed_signers");
        fs::write(
            &signers_path,
            format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n"),
        )
        .unwrap_or_else(|e| panic!("write signers: {e}"));
        let sign = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "file"])
            .arg(&sums_path)
            .status()
            .unwrap_or_else(|e| panic!("sign: {e}"));
        assert!(sign.success());

        // Tampered archive SHA-256 must fail before extraction.
        let err = apply_standalone_archive(
            &archive_path,
            "0000000000000000000000000000000000000000000000000000000000000000",
            &prefix,
            true,
        )
        .err()
        .unwrap_or_else(|| panic!("expected sha mismatch"));
        assert!(err.contains("SHA-256 verification failed"));

        let code = cmd_update(UpdateArgs {
            check: false,
            channel: Some("stable".to_owned()),
            from_dir: Some(rel_dir),
            signers: Some(signers_path),
            install_prefix: Some(prefix.clone()),
            yes: true,
            json: false,
        })
        .unwrap_or_else(|e| panic!("cmd_update apply: {e}"));
        assert_eq!(code, ExitCode::SUCCESS);

        let updated_srx = fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_else(|e| panic!("read updated srx: {e}"));
        let updated_srxd = fs::read_to_string(prefix.join("libexec/sharbh/srxd"))
            .unwrap_or_else(|e| panic!("read updated srxd: {e}"));
        assert!(updated_srx.contains("srx 9.9.9"));
        assert!(updated_srxd.contains("srxd 9.9.9"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardens_sshsig_signers_sums_urls_and_staged_symlinks() {
        // 1. Weak/zero Ed25519 key rejected.
        let mut zero_blob = Vec::new();
        let _ = push_ssh_string(&mut zero_blob, b"ssh-ed25519");
        let _ = push_ssh_string(&mut zero_blob, &[0u8; 32]);
        assert!(parse_strict_ed25519_key(&[0u8; 32]).is_err());
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        assert!(parse_strict_ed25519_key(&small_order).is_err());

        // 2. cert-authority option rejected.
        let ca_line = "sarvex@sharbh cert-authority,namespaces=\"file\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp";
        assert!(parse_allowed_signers(ca_line, "sarvex@sharbh", "file").is_err());

        // 3. Trailing junk after END SSH SIGNATURE rejected.
        let junk = format!("{SSHSIG_BEGIN}\nAAAA\n{SSHSIG_END}\nevil");
        assert!(
            verify_sshsig_ed25519(
                b"msg",
                &junk,
                DEFAULT_ALLOWED_SIGNERS,
                DEFAULT_PRINCIPAL,
                DEFAULT_NAMESPACE
            )
            .is_err()
        );

        // 4. Duplicate filename in SHA256SUMS rejected.
        let dup_sums = format!("{0}  a.tar.gz\n{0}  a.tar.gz\n", "a".repeat(64));
        assert!(parse_sha256sums(&dup_sums).is_err());

        // 5. Untrusted download URLs rejected.
        for bad_url in [
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/a.tar.gz?x=1"),
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/a.tar.gz#frag"),
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/a b.tar.gz"),
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/user@host.tar.gz"),
        ] {
            assert!(validate_download_url(&bad_url).is_err());
        }

        // 6. Symlink inside staged tree and symlinked --signers rejected on Unix.
        #[cfg(unix)]
        {
            let dir = tmp_dir("stage-sym");
            let target = dir.join("real");
            let _ = fs::write(&target, b"ok");
            let sym = dir.join("link");
            let _ = std::os::unix::fs::symlink(&target, &sym);
            assert!(verify_staged_tree_safe(&dir).is_err());
            assert!(read_regular_capped(&sym, MAX_SIGNERS_BYTES).is_err());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"v0.1.0\n"), 7);
        assert_eq!(exact, b"v0.1.0\n");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"v0.1.0-extra"), 6);
        assert_eq!(capped, b"v0.1.0");
        assert!(trunc_over);
    }

    #[test]
    fn hardens_signer_options_percent_urls_drive_entries_and_exclusive_staging() {
        let key_part =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp";
        // Case-insensitive cert-authority, unsupported valid-before, duplicate namespaces, unclosed quotes.
        for bad_line in [
            format!("sarvex@sharbh CERT-AUTHORITY,namespaces=\"file\" {key_part}"),
            format!("sarvex@sharbh valid-before=\"20200101\",namespaces=\"file\" {key_part}"),
            format!("sarvex@sharbh namespaces=\"git\",namespaces=\"file\" {key_part}"),
            format!("sarvex@sharbh namespaces=\"file {key_part}"),
        ] {
            assert!(parse_allowed_signers(&bad_line, "sarvex@sharbh", "file").is_err());
        }

        // Percent-encoded traversal rejected in download URLs.
        assert!(
            validate_download_url(&format!(
                "{ALLOWED_DOWNLOAD_PREFIX}v1.0.0/%2e%2e/evil.tar.gz"
            ))
            .is_err()
        );

        // Windows drive-letter entries and excessive entry count rejected in archive listing.
        assert!(validate_tar_listing_safe("C:evil.exe\n").is_err());
        assert!(validate_tar_listing_safe("d:/evil.exe\n").is_err());
        let huge = (0..=MAX_ARCHIVE_ENTRIES)
            .map(|i| format!("f{i}.txt\n"))
            .collect::<String>();
        assert!(validate_tar_listing_safe(&huge).is_err());

        // Exclusive staging directory fails if pre-created.
        let dir = tmp_dir("exclusive-stage");
        let existing = dir.join("already-here");
        assert!(create_private_dir_exclusive(&existing, "test").is_ok());
        assert!(create_private_dir_exclusive(&existing, "test").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
