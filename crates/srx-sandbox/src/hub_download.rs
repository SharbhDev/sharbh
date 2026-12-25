//! Chunk-verified resumable HTTPS weight download via `srx-proxy` (`ADR-0014`).
//!
//! Enforces `AirgapLocal` fail-closed blocking, dial-time DNS SSRF IP pinning,
//! pinned allowlists, `<= 5` redirect hops, cross-origin `Authorization` stripping,
//! exact byte ceilings, and `4 MiB` per-chunk + whole-file constant-time SHA-256 verification.

use crate::broker::is_bidi_or_invisible_control;
use crate::ssrf::split_authority_host_port;
use crate::tls_dial::{
    build_pqc_required_rustls_client_config, build_rustls_client_config,
    connect_pinned_tls_to_addr, dial_pinned_outbound_tls,
};
use crate::{
    PinnedAllowRule, SandboxError, check_redirect_with_targets, match_pinned_allowlist,
    parse_and_check_host_ip,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, HOST, LOCATION,
    RANGE, USER_AGENT,
};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use srx_proto::EgressTier;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Hard maximum redirect hops permitted for federated mirror downloads (`ADR-0014`).
pub const MAX_MIRROR_REDIRECTS: u8 = 5;
/// Hard maximum chunk size permitted for mirror `Range` verification (`4 MiB`).
pub const MAX_MIRROR_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
/// Hard maximum number of chunks permitted per mirror download (`ADR-0014`).
pub const MAX_MIRROR_CHUNKS: usize = 32_768;
/// Maximum HTTP response header budget honored before failing closed.
pub const MAX_MIRROR_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const MAX_MIRROR_URL_BYTES: usize = 2048;
const MIRROR_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Policy controlling outbound TLS, SSRF pinning, redirects, and optional auth stripping.
#[derive(Clone)]
pub struct HubDownloadPolicy {
    pub egress_tier: EgressTier,
    pub allow_lan_rfc1918: bool,
    pub pqc_strict_tls: bool,
    pub allowlist: Vec<PinnedAllowRule>,
    /// Additional host rules allowed ONLY on unauthenticated cross-origin redirects.
    pub redirect_host_allowlist: Vec<PinnedAllowRule>,
    pub max_redirects: u8,
    pub auth_bearer: Option<Zeroizing<String>>,
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Test-only address override preserving real `tokio-rustls` SNI and SSRF checks.
    pub tls_addr_override: Option<SocketAddr>,
}

impl Default for HubDownloadPolicy {
    fn default() -> Self {
        Self {
            egress_tier: EgressTier::AirgapLocal,
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            allowlist: Vec::new(),
            redirect_host_allowlist: Vec::new(),
            max_redirects: MAX_MIRROR_REDIRECTS,
            auth_bearer: None,
            tls_config: None,
            tls_addr_override: None,
        }
    }
}

/// Target descriptor for a bounded HTTPS snapshot or display-shard fetch (`ADR-0014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubFetchTarget {
    pub url: String,
    pub max_bytes: u64,
    pub expected_sha256: Option<String>,
}

/// Verified outcome returned after atomic `0400` rename of a fetched Hub artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubFetchResult {
    pub dest_path: PathBuf,
    pub sha256: String,
    pub bytes_written: u64,
    pub redirects_followed: u8,
    pub final_origin: String,
}

/// Target descriptor for a chunk-verified HTTPS model weight download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubDownloadTarget {
    pub url: String,
    pub expected_sha256: String,
    pub expected_bytes: u64,
    pub chunk_size: u32,
    pub chunk_sha256s: Vec<String>,
}

/// Verified outcome returned after atomic `0400` rename to `dest_path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubDownloadResult {
    pub dest_path: PathBuf,
    pub sha256: String,
    pub bytes_written: u64,
    pub chunks_verified: usize,
    pub chunks_resumed: usize,
    pub redirects_followed: u8,
    pub final_origin: String,
}

fn is_valid_sha256_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_sha256_lower(s: &str) -> Result<[u8; 32], SandboxError> {
    if !is_valid_sha256_lower(s) {
        return Err(SandboxError::PolicyDenied(format!(
            "invalid lowercase 64-hex sha256 digest: {s}"
        )));
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return Err(SandboxError::PolicyDenied("invalid hex nibble".into())),
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return Err(SandboxError::PolicyDenied("invalid hex nibble".into())),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn ct_verify_sha256(
    actual: [u8; 32],
    expected_hex: &str,
    context: &str,
) -> Result<(), SandboxError> {
    let expected = decode_sha256_lower(expected_hex)?;
    if actual.ct_eq(&expected).unwrap_u8() != 1 {
        return Err(SandboxError::PolicyDenied(format!(
            "SHA-256 mismatch for {context}"
        )));
    }
    Ok(())
}

fn is_ascii_digits_nonempty(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn validate_identity_content_encoding(headers: &hyper::HeaderMap) -> Result<(), SandboxError> {
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    let Some(enc_val) = encodings.next() else {
        return Ok(());
    };
    if encodings.next().is_some() {
        return Err(SandboxError::PolicyDenied(
            "duplicate Content-Encoding header rejected".into(),
        ));
    }
    let enc_str = enc_val
        .to_str()
        .map_err(|_| SandboxError::PolicyDenied("non-UTF-8 Content-Encoding header".into()))?;
    if !enc_str.trim().eq_ignore_ascii_case("identity") {
        return Err(SandboxError::PolicyDenied(
            "unexpected Content-Encoding header on mirror response".into(),
        ));
    }
    Ok(())
}

fn parse_https_url(raw: &str) -> Result<(String, String, u16, String), SandboxError> {
    if raw.is_empty()
        || raw.len() > MAX_MIRROR_URL_BYTES
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "mirror URL contains invalid characters".into(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(SandboxError::PolicyDenied(
            "mirror URL must use https:// scheme".into(),
        ));
    };
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let (a, tail) = rest.split_at(idx);
            let p = if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            };
            (a, p)
        }
        None => (rest, "/".to_owned()),
    };
    if authority.contains('@')
        || authority.contains('\\')
        || path_and_query.contains('#')
        || path_and_query.contains('\\')
    {
        return Err(SandboxError::PolicyDenied(
            "mirror URL must not contain credentials, backslash, or fragment".into(),
        ));
    }
    let (host, port_opt) = split_authority_host_port(authority)?;
    let port = port_opt.unwrap_or(443);
    Ok((
        authority.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port,
        path_and_query,
    ))
}

fn parse_content_range(header_val: &str) -> Result<(u64, u64, u64), SandboxError> {
    let Some(spec) = header_val.trim().strip_prefix("bytes ") else {
        return Err(SandboxError::PolicyDenied(
            "invalid Content-Range unit".into(),
        ));
    };
    let Some((range_part, total_part)) = spec.split_once('/') else {
        return Err(SandboxError::PolicyDenied(
            "missing total in Content-Range".into(),
        ));
    };
    let Some((start_s, end_s)) = range_part.split_once('-') else {
        return Err(SandboxError::PolicyDenied(
            "invalid bounds in Content-Range".into(),
        ));
    };
    if !is_ascii_digits_nonempty(start_s)
        || !is_ascii_digits_nonempty(end_s)
        || !is_ascii_digits_nonempty(total_part)
    {
        return Err(SandboxError::PolicyDenied(
            "Content-Range bounds must contain ASCII digits only".into(),
        ));
    }
    let start: u64 = start_s
        .parse()
        .map_err(|_| SandboxError::PolicyDenied("invalid Content-Range start".into()))?;
    let end: u64 = end_s
        .parse()
        .map_err(|_| SandboxError::PolicyDenied("invalid Content-Range end".into()))?;
    let total: u64 = total_part
        .parse()
        .map_err(|_| SandboxError::PolicyDenied("invalid Content-Range total".into()))?;
    if start > end || end >= total {
        return Err(SandboxError::PolicyDenied(
            "Content-Range bounds out of order".into(),
        ));
    }
    Ok((start, end, total))
}

fn validate_parent_dir(dest_path: &Path) -> Result<PathBuf, SandboxError> {
    let parent = dest_path
        .parent()
        .ok_or_else(|| SandboxError::PolicyDenied("dest_path missing parent directory".into()))?;
    if parent.as_os_str().is_empty() {
        return Err(SandboxError::PolicyDenied(
            "dest_path parent must not be empty".into(),
        ));
    }
    let meta = std::fs::symlink_metadata(parent).map_err(|e| {
        SandboxError::HelperSpawnFailed(format!("stat parent {}: {e}", parent.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SandboxError::PolicyDenied(
            "dest_path parent must be a regular non-symlink directory".into(),
        ));
    }
    Ok(parent.to_path_buf())
}

fn is_unsafe_download_char(c: char) -> bool {
    c.is_control() || is_bidi_or_invisible_control(c) || matches!(c, '\u{E0000}'..='\u{E007F}')
}

fn validate_auth_bearer(policy: &HubDownloadPolicy) -> Result<(), SandboxError> {
    if let Some(ref token) = policy.auth_bearer
        && (token.is_empty() || token.chars().any(is_unsafe_download_char))
    {
        return Err(SandboxError::PolicyDenied(
            "auth_bearer token is empty or contains invalid characters".into(),
        ));
    }
    Ok(())
}

fn ensure_dest_not_symlink_or_special(dest_path: &Path) -> Result<(), SandboxError> {
    if let Ok(meta) = std::fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SandboxError::PolicyDenied(
            "dest_path must not be a symlink or special file".into(),
        ));
    }
    Ok(())
}

fn part_path_for(dest_path: &Path) -> Result<PathBuf, SandboxError> {
    if dest_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SandboxError::PolicyDenied(
            "dest_path must not contain '..' traversal components".into(),
        ));
    }
    let full = dest_path.to_string_lossy();
    if full.chars().any(is_unsafe_download_char) {
        return Err(SandboxError::PolicyDenied(
            "dest_path must not contain control or BiDi characters".into(),
        ));
    }
    let name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SandboxError::PolicyDenied("dest_path must have UTF-8 filename".into()))?;
    if name.is_empty() || name.chars().any(is_unsafe_download_char) {
        return Err(SandboxError::PolicyDenied(
            "dest_path filename must not contain control or BiDi characters".into(),
        ));
    }
    Ok(dest_path.with_file_name(format!("{name}.part")))
}

fn ensure_regular_file(file: &std::fs::File) -> Result<std::fs::Metadata, SandboxError> {
    let meta = file
        .metadata()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("fstat part file: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(SandboxError::PolicyDenied(
            "partial download handle is not a regular file".into(),
        ));
    }
    Ok(meta)
}

fn open_part_file_truncate(part_path: &Path) -> Result<std::fs::File, SandboxError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK)
            .mode(0o600);
    }
    let file = opts.open(part_path).map_err(|e| {
        SandboxError::HelperSpawnFailed(format!("open part {}: {e}", part_path.display()))
    })?;
    let _ = ensure_regular_file(&file)?;
    Ok(file)
}

fn open_part_file_rw_nofollow(part_path: &Path) -> Result<std::fs::File, SandboxError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK)
            .mode(0o600);
    }
    let file = opts.open(part_path).map_err(|e| {
        SandboxError::HelperSpawnFailed(format!("open resume part {}: {e}", part_path.display()))
    })?;
    let _ = ensure_regular_file(&file)?;
    Ok(file)
}

/// Verifies whether `chunk_bytes` matches `expected_hex` using linear SHA-256 or BEP 52 Merkle hash.
fn verify_chunk_digest(
    chunk_bytes: &[u8],
    expected_hex: &str,
    bep52_piece_mode: bool,
    context: &str,
) -> Result<(), SandboxError> {
    let digest: [u8; 32] = if bep52_piece_mode {
        compute_bep52_piece_hash(chunk_bytes)
    } else {
        Sha256::digest(chunk_bytes).into()
    };
    ct_verify_sha256(digest, expected_hex, context)
}

/// `BEP 52` Merkle block size (`16 KiB`).
pub const BEP52_BLOCK_BYTES: usize = 16 * 1024;

fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Computes the `BEP 52` `16 KiB`-block `SHA-256` Merkle root for one piece.
pub fn compute_bep52_piece_hash(piece_bytes: &[u8]) -> [u8; 32] {
    if piece_bytes.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = piece_bytes
        .chunks(BEP52_BLOCK_BYTES)
        .map(|chunk| Sha256::digest(chunk).into())
        .collect();
    if level.len() == 1 {
        return level[0];
    }
    let target_len = level.len().next_power_of_two();
    level.resize(target_len, [0u8; 32]);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Reduces piece-layer `SHA-256` hashes into the full-file `BEP 52` Merkle root.
pub fn compute_bep52_merkle_root_from_pieces(piece_hashes: &[[u8; 32]]) -> [u8; 32] {
    if piece_hashes.is_empty() {
        return [0u8; 32];
    }
    if piece_hashes.len() == 1 {
        return piece_hashes[0];
    }
    let mut level = piece_hashes.to_vec();
    let target_len = level.len().next_power_of_two();
    level.resize(target_len, [0u8; 32]);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Target descriptor for an allowlisted `BEP 19` WebSeed verified with `BEP 52` Merkle hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSeedBep52Target {
    pub url: String,
    pub expected_bytes: u64,
    pub piece_length: u32,
    pub piece_hashes: Vec<String>,
    pub expected_merkle_root: String,
}

fn prepare_part_file(
    part_path: &Path,
    target: &HubDownloadTarget,
    bep52_piece_mode: bool,
) -> Result<(std::fs::File, usize, u64, Sha256), SandboxError> {
    let chunk_size_u64 = u64::from(target.chunk_size);
    if let Ok(meta) = std::fs::symlink_metadata(part_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SandboxError::PolicyDenied(
                "partial download path must not be a symlink or special file".into(),
            ));
        }
        let existing_len = meta.len();
        if existing_len > 0
            && existing_len <= target.expected_bytes
            && existing_len.is_multiple_of(chunk_size_u64)
            && !target.chunk_sha256s.is_empty()
        {
            let resume_chunks = usize::try_from(existing_len / chunk_size_u64).unwrap_or(0);
            if resume_chunks > 0 && resume_chunks <= target.chunk_sha256s.len() {
                let mut file = open_part_file_rw_nofollow(part_path)?;
                let opened_meta = ensure_regular_file(&file)?;
                if opened_meta.len() != existing_len {
                    return Err(SandboxError::PolicyDenied(
                        "partial download file size changed during resume open".into(),
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
                        return Err(SandboxError::PolicyDenied(
                            "partial download file changed during resume open".into(),
                        ));
                    }
                }
                let mut full_hasher = Sha256::new();
                let mut buf = vec![0u8; usize::try_from(chunk_size_u64).unwrap_or(65_536)];
                let mut all_ok = true;
                for expected_chunk in target.chunk_sha256s.iter().take(resume_chunks) {
                    if file.read_exact(&mut buf).is_err() {
                        all_ok = false;
                        break;
                    }
                    if verify_chunk_digest(
                        &buf,
                        expected_chunk,
                        bep52_piece_mode,
                        "resume prefix chunk",
                    )
                    .is_err()
                    {
                        all_ok = false;
                        break;
                    }
                    full_hasher.update(&buf);
                }
                if all_ok {
                    file.set_len(existing_len).map_err(|e| {
                        SandboxError::HelperSpawnFailed(format!("clamp part EOF: {e}"))
                    })?;
                    file.seek(SeekFrom::Start(existing_len)).map_err(|e| {
                        SandboxError::HelperSpawnFailed(format!("seek part offset: {e}"))
                    })?;
                    return Ok((file, resume_chunks, existing_len, full_hasher));
                }
                drop(file);
            }
        }
    }
    let file = open_part_file_truncate(part_path)?;
    Ok((file, 0, 0, Sha256::new()))
}

fn validate_target(
    target: &HubDownloadTarget,
    policy: &HubDownloadPolicy,
) -> Result<(usize, u64), SandboxError> {
    if policy.egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::SsrfBlocked {
            target_ip: target.url.clone(),
            rule: "airgap_local_denied".to_owned(),
        });
    }
    let _ = decode_sha256_lower(&target.expected_sha256)?;
    if target.expected_bytes == 0 {
        return Err(SandboxError::PolicyDenied(
            "expected_bytes must be greater than zero".into(),
        ));
    }
    if target.chunk_size == 0 || target.chunk_size > MAX_MIRROR_CHUNK_BYTES {
        return Err(SandboxError::PolicyDenied(format!(
            "chunk_size must be 1..={MAX_MIRROR_CHUNK_BYTES}"
        )));
    }
    let total_chunks_u64 = target.expected_bytes.div_ceil(u64::from(target.chunk_size));
    let total_chunks = usize::try_from(total_chunks_u64)
        .map_err(|_| SandboxError::PolicyDenied("chunk count overflow".into()))?;
    if total_chunks == 0 || total_chunks > MAX_MIRROR_CHUNKS {
        return Err(SandboxError::PolicyDenied(format!(
            "chunk count {total_chunks} must be 1..={MAX_MIRROR_CHUNKS}"
        )));
    }
    if !target.chunk_sha256s.is_empty() {
        if target.chunk_sha256s.len() != total_chunks {
            return Err(SandboxError::PolicyDenied(format!(
                "expected {total_chunks} chunk hashes, got {}",
                target.chunk_sha256s.len()
            )));
        }
        for digest in &target.chunk_sha256s {
            let _ = decode_sha256_lower(digest)?;
        }
    }
    let (_, host, _, path_and_query) = parse_https_url(&target.url)?;
    parse_and_check_host_ip(&host, policy.egress_tier, policy.allow_lan_rfc1918)?;
    let clean_path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(&path_and_query);
    if match_pinned_allowlist("https", &host, clean_path, &policy.allowlist).is_none() {
        return Err(SandboxError::PolicyDenied(format!(
            "mirror target '{host}{clean_path}' not permitted by pinned allowlist"
        )));
    }
    Ok((total_chunks, total_chunks_u64))
}

fn resolve_hub_tls_config(
    policy: &HubDownloadPolicy,
) -> Result<Arc<rustls::ClientConfig>, SandboxError> {
    match &policy.tls_config {
        Some(cfg) => Ok(Arc::clone(cfg)),
        None if policy.pqc_strict_tls => Ok(Arc::new(build_pqc_required_rustls_client_config()?)),
        None => Ok(Arc::new(build_rustls_client_config()?)),
    }
}

/// Streams a model weight over HTTPS `Range` requests with per-chunk and whole-file SHA-256 verification.
pub async fn download_verified_weight(
    target: &HubDownloadTarget,
    dest_path: &Path,
    policy: &HubDownloadPolicy,
) -> Result<HubDownloadResult, SandboxError> {
    download_verified_inner(
        target,
        dest_path,
        policy,
        false,
        Some(&target.expected_sha256),
    )
    .await
}

/// Streams an allowlisted `BEP 19` WebSeed over HTTPS `Range` requests, verifying every piece
/// with `BEP 52` `16 KiB` `SHA-256` Merkle subtrees before writing to disk (`ADR-0016`).
pub async fn download_verified_webseed(
    target: &WebSeedBep52Target,
    dest_path: &Path,
    policy: &HubDownloadPolicy,
) -> Result<HubDownloadResult, SandboxError> {
    if !(BEP52_BLOCK_BYTES as u32..=MAX_MIRROR_CHUNK_BYTES).contains(&target.piece_length)
        || !target.piece_length.is_power_of_two()
    {
        return Err(SandboxError::PolicyDenied(format!(
            "WebSeed piece_length {} must be power of 2 in {BEP52_BLOCK_BYTES}..={MAX_MIRROR_CHUNK_BYTES}",
            target.piece_length
        )));
    }
    let expected_pieces_u64 = target
        .expected_bytes
        .div_ceil(u64::from(target.piece_length));
    let expected_pieces = usize::try_from(expected_pieces_u64)
        .map_err(|_| SandboxError::PolicyDenied("WebSeed piece count overflow".into()))?;
    if expected_pieces == 0 || target.piece_hashes.len() != expected_pieces {
        return Err(SandboxError::PolicyDenied(format!(
            "WebSeed expected {expected_pieces} piece hashes, got {}",
            target.piece_hashes.len()
        )));
    }
    let mut decoded = Vec::with_capacity(expected_pieces);
    for h in &target.piece_hashes {
        decoded.push(decode_sha256_lower(h)?);
    }
    let merkle_root = compute_bep52_merkle_root_from_pieces(&decoded);
    ct_verify_sha256(
        merkle_root,
        &target.expected_merkle_root,
        "BEP 52 merkle root",
    )?;

    let adapter = HubDownloadTarget {
        url: target.url.clone(),
        expected_sha256: target.expected_merkle_root.clone(),
        expected_bytes: target.expected_bytes,
        chunk_size: target.piece_length,
        chunk_sha256s: target.piece_hashes.clone(),
    };
    download_verified_inner(&adapter, dest_path, policy, true, None).await
}

async fn download_verified_inner(
    target: &HubDownloadTarget,
    dest_path: &Path,
    policy: &HubDownloadPolicy,
    bep52_piece_mode: bool,
    expected_linear_sha256: Option<&str>,
) -> Result<HubDownloadResult, SandboxError> {
    validate_auth_bearer(policy)?;
    let (total_chunks, _) = validate_target(target, policy)?;
    let _ = validate_parent_dir(dest_path)?;
    let part_path = part_path_for(dest_path)?;
    ensure_dest_not_symlink_or_special(dest_path)?;

    let tls_cfg = resolve_hub_tls_config(policy)?;
    let max_redirects = policy.max_redirects.min(MAX_MIRROR_REDIRECTS);
    let (mut part_file, start_chunk, mut bytes_written, mut full_hasher) =
        prepare_part_file(&part_path, target, bep52_piece_mode)?;

    let mut cur_url = target.url.clone();
    let mut send_auth = policy.auth_bearer.is_some();
    let mut redirects_followed = 0u8;
    let user_agent = format!("sharbh-srx/{}", env!("CARGO_PKG_VERSION"));
    let chunk_size_u64 = u64::from(target.chunk_size);

    for chunk_idx in start_chunk..total_chunks {
        let range_start = (chunk_idx as u64).saturating_mul(chunk_size_u64);
        let remaining = target.expected_bytes.saturating_sub(range_start);
        let expected_chunk_len = remaining.min(chunk_size_u64);
        let range_end_inclusive = range_start
            .saturating_add(expected_chunk_len)
            .saturating_sub(1);

        let chunk_bytes = loop {
            let (authority, host, port, path_and_query) = parse_https_url(&cur_url)?;
            parse_and_check_host_ip(&host, policy.egress_tier, policy.allow_lan_rfc1918)?;
            let clean_path = path_and_query
                .split(['?', '#'])
                .next()
                .unwrap_or(&path_and_query);
            let primary_ok =
                match_pinned_allowlist("https", &host, clean_path, &policy.allowlist).is_some();
            let redirect_ok = redirects_followed > 0
                && !send_auth
                && match_pinned_allowlist(
                    "https",
                    &host,
                    clean_path,
                    &policy.redirect_host_allowlist,
                )
                .is_some();
            if !primary_ok && !redirect_ok {
                return Err(SandboxError::PolicyDenied(format!(
                    "mirror hop '{host}{clean_path}' not permitted by pinned allowlist"
                )));
            }

            let tls_stream = if let Some(override_addr) = policy.tls_addr_override {
                connect_pinned_tls_to_addr(override_addr, &host, Arc::clone(&tls_cfg)).await?
            } else {
                dial_pinned_outbound_tls(
                    &host,
                    port,
                    policy.egress_tier,
                    policy.allow_lan_rfc1918,
                    Arc::clone(&tls_cfg),
                )
                .await?
            };
            let io = TokioIo::new(tls_stream);
            let (mut sender, conn) =
                tokio::time::timeout(MIRROR_IO_TIMEOUT, hyper::client::conn::http1::handshake(io))
                    .await
                    .map_err(|_| {
                        SandboxError::HelperSpawnFailed("mirror HTTP handshake timed out".into())
                    })?
                    .map_err(|e| {
                        SandboxError::HelperSpawnFailed(format!(
                            "mirror HTTP handshake failed: {e}"
                        ))
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut req_builder = Request::builder()
                .method("GET")
                .uri(&path_and_query)
                .header(HOST, &authority)
                .header(USER_AGENT, &user_agent)
                .header(RANGE, format!("bytes={range_start}-{range_end_inclusive}"))
                .header(CONNECTION, "close");
            if send_auth && let Some(ref token) = policy.auth_bearer {
                req_builder =
                    req_builder.header(AUTHORIZATION, format!("Bearer {}", token.as_str()));
            }
            let req = req_builder.body(Full::new(Bytes::new())).map_err(|e| {
                SandboxError::PolicyDenied(format!("build GET request failed: {e}"))
            })?;

            let mut resp = tokio::time::timeout(MIRROR_IO_TIMEOUT, sender.send_request(req))
                .await
                .map_err(|_| SandboxError::HelperSpawnFailed("mirror response timed out".into()))?
                .map_err(|e| {
                    SandboxError::HelperSpawnFailed(format!("mirror request failed: {e}"))
                })?;

            let header_bytes: usize = resp
                .headers()
                .iter()
                .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
                .sum();
            if header_bytes > MAX_MIRROR_RESPONSE_HEADER_BYTES {
                return Err(SandboxError::PolicyDenied(
                    "mirror response headers exceed limit".into(),
                ));
            }

            let status = resp.status();
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                let mut locs = resp.headers().get_all(LOCATION).iter();
                let Some(loc_val) = locs.next() else {
                    return Err(SandboxError::RedirectBlocked {
                        location: "<missing-or-invalid-location>".to_owned(),
                    });
                };
                if locs.next().is_some() {
                    return Err(SandboxError::RedirectBlocked {
                        location: "<duplicate-location>".to_owned(),
                    });
                }
                let loc = loc_val
                    .to_str()
                    .map_err(|_| SandboxError::RedirectBlocked {
                        location: "<missing-or-invalid-location>".to_owned(),
                    })?
                    .to_owned();
                let decision = check_redirect_with_targets(
                    "https",
                    &authority,
                    &loc,
                    &policy.allowlist,
                    &policy.redirect_host_allowlist,
                    policy.egress_tier,
                    redirects_followed,
                    max_redirects,
                )?;
                if decision.strip_auth_headers {
                    send_auth = false;
                }
                redirects_followed = redirects_followed.saturating_add(1);
                cur_url = loc;
                continue;
            }

            if status == StatusCode::PARTIAL_CONTENT {
                let mut cr_headers = resp.headers().get_all(CONTENT_RANGE).iter();
                let Some(cr_val) = cr_headers.next() else {
                    return Err(SandboxError::PolicyDenied(
                        "206 response missing Content-Range".into(),
                    ));
                };
                if cr_headers.next().is_some() {
                    return Err(SandboxError::PolicyDenied(
                        "duplicate Content-Range header rejected".into(),
                    ));
                }
                let cr = cr_val.to_str().map_err(|_| {
                    SandboxError::PolicyDenied("non-UTF-8 Content-Range header".into())
                })?;
                let (cr_start, cr_end, cr_total) = parse_content_range(cr)?;
                if cr_start != range_start
                    || cr_end != range_end_inclusive
                    || cr_total != target.expected_bytes
                {
                    return Err(SandboxError::PolicyDenied(
                        "Content-Range bounds mismatch requested chunk".into(),
                    ));
                }
            } else if status == StatusCode::OK {
                if total_chunks != 1 || range_start != 0 {
                    return Err(SandboxError::PolicyDenied(
                        "server ignored Range header for multi-chunk download".into(),
                    ));
                }
            } else {
                return Err(SandboxError::HelperSpawnFailed(format!(
                    "unexpected mirror HTTP status {status}"
                )));
            }
            validate_identity_content_encoding(resp.headers())?;

            let mut cl_headers = resp.headers().get_all(CONTENT_LENGTH).iter();
            if let Some(cl_val) = cl_headers.next() {
                if cl_headers.next().is_some() {
                    return Err(SandboxError::PolicyDenied(
                        "duplicate Content-Length header rejected".into(),
                    ));
                }
                let cl_str = cl_val.to_str().map_err(|_| {
                    SandboxError::PolicyDenied("non-UTF-8 Content-Length header".into())
                })?;
                if !is_ascii_digits_nonempty(cl_str) {
                    return Err(SandboxError::PolicyDenied(
                        "invalid Content-Length header".into(),
                    ));
                }
                let cl: u64 = cl_str.parse().map_err(|_| {
                    SandboxError::PolicyDenied("invalid Content-Length header".into())
                })?;
                if cl > expected_chunk_len
                    || bytes_written.saturating_add(cl) > target.expected_bytes
                {
                    return Err(SandboxError::PolicyDenied(
                        "download exceeded expected byte ceiling".into(),
                    ));
                }
            }

            let cap =
                usize::try_from(expected_chunk_len).unwrap_or(MAX_MIRROR_CHUNK_BYTES as usize);
            let mut buf = Vec::with_capacity(cap.min(64 * 1024));
            let body = resp.body_mut();
            while let Some(frame_res) = tokio::time::timeout(MIRROR_IO_TIMEOUT, body.frame())
                .await
                .map_err(|_| SandboxError::HelperSpawnFailed("mirror body read timed out".into()))?
            {
                let frame = frame_res.map_err(|e| {
                    SandboxError::HelperSpawnFailed(format!("mirror body error: {e}"))
                })?;
                if let Ok(data) = frame.into_data() {
                    let next_chunk_len = (buf.len() as u64).saturating_add(data.len() as u64);
                    if next_chunk_len > expected_chunk_len
                        || bytes_written.saturating_add(next_chunk_len) > target.expected_bytes
                    {
                        return Err(SandboxError::PolicyDenied(
                            "download exceeded expected byte ceiling".into(),
                        ));
                    }
                    buf.extend_from_slice(&data);
                }
            }
            if buf.len() as u64 != expected_chunk_len {
                return Err(SandboxError::PolicyDenied(format!(
                    "short chunk read: got {} bytes, expected {expected_chunk_len}",
                    buf.len()
                )));
            }
            break buf;
        };

        if let Some(expected_chunk_hex) = target.chunk_sha256s.get(chunk_idx) {
            verify_chunk_digest(
                &chunk_bytes,
                expected_chunk_hex,
                bep52_piece_mode,
                &format!("chunk {chunk_idx}"),
            )?;
        }

        part_file
            .write_all(&chunk_bytes)
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("write part chunk: {e}")))?;
        full_hasher.update(&chunk_bytes);
        bytes_written = bytes_written.saturating_add(chunk_bytes.len() as u64);
    }

    if bytes_written != target.expected_bytes {
        return Err(SandboxError::PolicyDenied(format!(
            "downloaded {bytes_written} bytes, expected {}",
            target.expected_bytes
        )));
    }
    let full_digest: [u8; 32] = full_hasher.finalize().into();
    let result_sha256 = if let Some(expected_linear) = expected_linear_sha256 {
        ct_verify_sha256(full_digest, expected_linear, "full weight file")?;
        expected_linear.to_owned()
    } else {
        target.expected_sha256.clone()
    };

    part_file
        .sync_all()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("fsync part file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        part_file
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("fchmod part file: {e}")))?;
    }
    drop(part_file);
    ensure_dest_not_symlink_or_special(dest_path)?;
    std::fs::rename(&part_path, dest_path)
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("rename verified weight: {e}")))?;

    let (_, final_host, final_port, _) = parse_https_url(&cur_url)?;
    let final_origin = if final_port == 443 {
        format!("https://{final_host}")
    } else {
        format!("https://{final_host}:{final_port}")
    };

    Ok(HubDownloadResult {
        dest_path: dest_path.to_path_buf(),
        sha256: result_sha256,
        bytes_written,
        chunks_verified: total_chunks,
        chunks_resumed: start_chunk,
        redirects_followed,
        final_origin,
    })
}

fn encode_sha256_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Fetches a bounded HTTPS Hub snapshot or display shard atomically with `0o400` permissions.
pub async fn download_hub_artifact(
    target: &HubFetchTarget,
    dest_path: &Path,
    policy: &HubDownloadPolicy,
) -> Result<HubFetchResult, SandboxError> {
    if policy.egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::SsrfBlocked {
            target_ip: target.url.clone(),
            rule: "airgap_local_denied".to_owned(),
        });
    }
    validate_auth_bearer(policy)?;
    if target.max_bytes == 0 {
        return Err(SandboxError::PolicyDenied(
            "max_bytes must be greater than zero".into(),
        ));
    }
    if let Some(ref exp) = target.expected_sha256 {
        let _ = decode_sha256_lower(exp)?;
    }
    let (_, init_host, _, init_path) = parse_https_url(&target.url)?;
    parse_and_check_host_ip(&init_host, policy.egress_tier, policy.allow_lan_rfc1918)?;
    let init_clean_path = init_path.split(['?', '#']).next().unwrap_or(&init_path);
    if match_pinned_allowlist("https", &init_host, init_clean_path, &policy.allowlist).is_none() {
        return Err(SandboxError::PolicyDenied(format!(
            "hub target '{init_host}{init_clean_path}' not permitted by pinned allowlist"
        )));
    }
    let _ = validate_parent_dir(dest_path)?;
    let part_path = part_path_for(dest_path)?;
    ensure_dest_not_symlink_or_special(dest_path)?;
    if let Ok(meta) = std::fs::symlink_metadata(&part_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SandboxError::PolicyDenied(
            "partial download path must not be a symlink or special file".into(),
        ));
    }

    let tls_cfg = resolve_hub_tls_config(policy)?;
    let max_redirects = policy.max_redirects.min(MAX_MIRROR_REDIRECTS);
    let user_agent = format!("sharbh-srx/{}", env!("CARGO_PKG_VERSION"));
    let mut cur_url = target.url.clone();
    let mut send_auth = policy.auth_bearer.is_some();
    let mut redirects_followed = 0u8;

    let (body_bytes, full_digest) = loop {
        let (authority, host, port, path_and_query) = parse_https_url(&cur_url)?;
        parse_and_check_host_ip(&host, policy.egress_tier, policy.allow_lan_rfc1918)?;
        let clean_path = path_and_query
            .split(['?', '#'])
            .next()
            .unwrap_or(&path_and_query);
        let primary_ok =
            match_pinned_allowlist("https", &host, clean_path, &policy.allowlist).is_some();
        let redirect_ok = redirects_followed > 0
            && !send_auth
            && match_pinned_allowlist("https", &host, clean_path, &policy.redirect_host_allowlist)
                .is_some();
        if !primary_ok && !redirect_ok {
            return Err(SandboxError::PolicyDenied(format!(
                "hub hop '{host}{clean_path}' not permitted by pinned allowlist"
            )));
        }

        let tls_stream = if let Some(override_addr) = policy.tls_addr_override {
            connect_pinned_tls_to_addr(override_addr, &host, Arc::clone(&tls_cfg)).await?
        } else {
            dial_pinned_outbound_tls(
                &host,
                port,
                policy.egress_tier,
                policy.allow_lan_rfc1918,
                Arc::clone(&tls_cfg),
            )
            .await?
        };
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) =
            tokio::time::timeout(MIRROR_IO_TIMEOUT, hyper::client::conn::http1::handshake(io))
                .await
                .map_err(|_| {
                    SandboxError::HelperSpawnFailed("hub HTTP handshake timed out".into())
                })?
                .map_err(|e| {
                    SandboxError::HelperSpawnFailed(format!("hub HTTP handshake failed: {e}"))
                })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = Request::builder()
            .method("GET")
            .uri(&path_and_query)
            .header(HOST, &authority)
            .header(USER_AGENT, &user_agent)
            .header(CONNECTION, "close");
        if send_auth && let Some(ref token) = policy.auth_bearer {
            req_builder = req_builder.header(AUTHORIZATION, format!("Bearer {}", token.as_str()));
        }
        let req = req_builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| SandboxError::PolicyDenied(format!("build GET request failed: {e}")))?;

        let mut resp = tokio::time::timeout(MIRROR_IO_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| SandboxError::HelperSpawnFailed("hub response timed out".into()))?
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("hub request failed: {e}")))?;

        let header_bytes: usize = resp
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
            .sum();
        if header_bytes > MAX_MIRROR_RESPONSE_HEADER_BYTES {
            return Err(SandboxError::PolicyDenied(
                "hub response headers exceed limit".into(),
            ));
        }

        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            let mut locs = resp.headers().get_all(LOCATION).iter();
            let Some(loc_val) = locs.next() else {
                return Err(SandboxError::RedirectBlocked {
                    location: "<missing-or-invalid-location>".to_owned(),
                });
            };
            if locs.next().is_some() {
                return Err(SandboxError::RedirectBlocked {
                    location: "<duplicate-location>".to_owned(),
                });
            }
            let loc = loc_val
                .to_str()
                .map_err(|_| SandboxError::RedirectBlocked {
                    location: "<missing-or-invalid-location>".to_owned(),
                })?
                .to_owned();
            let decision = check_redirect_with_targets(
                "https",
                &authority,
                &loc,
                &policy.allowlist,
                &policy.redirect_host_allowlist,
                policy.egress_tier,
                redirects_followed,
                max_redirects,
            )?;
            if decision.strip_auth_headers {
                send_auth = false;
            }
            redirects_followed = redirects_followed.saturating_add(1);
            cur_url = loc;
            continue;
        }

        if status != StatusCode::OK {
            return Err(SandboxError::HelperSpawnFailed(format!(
                "unexpected hub HTTP status {status}"
            )));
        }
        validate_identity_content_encoding(resp.headers())?;

        let mut declared_cl: Option<u64> = None;
        let mut cl_headers = resp.headers().get_all(CONTENT_LENGTH).iter();
        if let Some(cl_val) = cl_headers.next() {
            if cl_headers.next().is_some() {
                return Err(SandboxError::PolicyDenied(
                    "duplicate Content-Length header rejected".into(),
                ));
            }
            let cl_str = cl_val.to_str().map_err(|_| {
                SandboxError::PolicyDenied("non-UTF-8 Content-Length header".into())
            })?;
            if !is_ascii_digits_nonempty(cl_str) {
                return Err(SandboxError::PolicyDenied(
                    "invalid Content-Length header".into(),
                ));
            }
            let cl: u64 = cl_str
                .parse()
                .map_err(|_| SandboxError::PolicyDenied("invalid Content-Length header".into()))?;
            if cl > target.max_bytes {
                return Err(SandboxError::PolicyDenied(
                    "hub artifact exceeded max_bytes ceiling".into(),
                ));
            }
            declared_cl = Some(cl);
        }

        let mut buf = Vec::new();
        let mut hasher = Sha256::new();
        let body = resp.body_mut();
        while let Some(frame_res) = tokio::time::timeout(MIRROR_IO_TIMEOUT, body.frame())
            .await
            .map_err(|_| SandboxError::HelperSpawnFailed("hub body read timed out".into()))?
        {
            let frame = frame_res
                .map_err(|e| SandboxError::HelperSpawnFailed(format!("hub body error: {e}")))?;
            if let Ok(data) = frame.into_data() {
                let next_len = (buf.len() as u64).saturating_add(data.len() as u64);
                if next_len > target.max_bytes {
                    return Err(SandboxError::PolicyDenied(
                        "hub artifact exceeded max_bytes ceiling".into(),
                    ));
                }
                hasher.update(&data);
                buf.extend_from_slice(&data);
            }
        }
        if let Some(expected_cl) = declared_cl
            && buf.len() as u64 != expected_cl
        {
            return Err(SandboxError::PolicyDenied(format!(
                "hub artifact body length {} did not match Content-Length {expected_cl}",
                buf.len()
            )));
        }
        let digest: [u8; 32] = hasher.finalize().into();
        break (buf, digest);
    };

    if let Some(ref exp_hex) = target.expected_sha256 {
        ct_verify_sha256(full_digest, exp_hex, "hub artifact")?;
    }
    let sha256 = encode_sha256_lower(&full_digest);
    let mut part_file = open_part_file_truncate(&part_path)?;
    part_file
        .write_all(&body_bytes)
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("write hub part file: {e}")))?;
    part_file
        .sync_all()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("fsync hub part file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        part_file
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("fchmod hub part file: {e}")))?;
    }
    drop(part_file);
    ensure_dest_not_symlink_or_special(dest_path)?;
    std::fs::rename(&part_path, dest_path)
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("rename hub artifact: {e}")))?;

    let (_, final_host, final_port, _) = parse_https_url(&cur_url)?;
    let final_origin = if final_port == 443 {
        format!("https://{final_host}")
    } else {
        format!("https://{final_host}:{final_port}")
    };

    Ok(HubFetchResult {
        dest_path: dest_path.to_path_buf(),
        sha256,
        bytes_written: body_bytes.len() as u64,
        redirects_followed,
        final_origin,
    })
}

/// Executes [`download_hub_artifact`] synchronously on a one-shot `current_thread` Tokio runtime.
pub fn download_hub_artifact_blocking(
    target: &HubFetchTarget,
    dest_path: &Path,
    policy: &HubDownloadPolicy,
) -> Result<HubFetchResult, SandboxError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("build fetch tokio runtime: {e}")))?;
    rt.block_on(download_hub_artifact(target, dest_path, policy))
}

#[cfg(all(test, not(feature = "pqc-tls")))]
mod tests {
    use super::*;

    #[test]
    fn resolve_hub_tls_config_fails_closed_without_pqc_tls_feature() {
        let policy = HubDownloadPolicy {
            pqc_strict_tls: true,
            ..HubDownloadPolicy::default()
        };
        assert!(matches!(
            resolve_hub_tls_config(&policy),
            Err(SandboxError::PolicyDenied(_))
        ));
    }
}

#[cfg(test)]
mod hub_download_hardening_tests {
    use super::*;

    #[test]
    fn part_path_for_rejects_parent_traversal_and_unicode_tags() {
        let traversal = Path::new("/tmp/safe/../escape.bin");
        assert!(matches!(
            part_path_for(traversal),
            Err(SandboxError::PolicyDenied(_))
        ));
        let tag_path = Path::new("/tmp/model\u{E0001}.bin");
        assert!(matches!(
            part_path_for(tag_path),
            Err(SandboxError::PolicyDenied(_))
        ));
        assert!(part_path_for(Path::new("/tmp/model.bin")).is_ok());
    }

    #[test]
    fn validate_auth_bearer_rejects_empty_control_and_unicode_tag_tokens() {
        let base = HubDownloadPolicy {
            egress_tier: EgressTier::Standard,
            allow_lan_rfc1918: false,
            allowlist: Vec::new(),
            redirect_host_allowlist: Vec::new(),
            max_redirects: 0,
            auth_bearer: Some(Zeroizing::new(String::new())),
            tls_config: None,
            tls_addr_override: None,
        };
        assert!(matches!(
            validate_auth_bearer(&base),
            Err(SandboxError::PolicyDenied(_))
        ));

        let mut with_tag = base.clone();
        with_tag.auth_bearer = Some(Zeroizing::new("tok\u{E0020}en".to_owned()));
        assert!(matches!(
            validate_auth_bearer(&with_tag),
            Err(SandboxError::PolicyDenied(_))
        ));

        let mut valid = base;
        valid.auth_bearer = Some(Zeroizing::new("valid-token-123".to_owned()));
        assert!(validate_auth_bearer(&valid).is_ok());
    }
}
