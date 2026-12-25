//! Capability-grant `srx-media://` byte-range stream protocol (`FF-052`).
//!
//! Enforces scoped per-file HMAC-SHA256 capability tokens, expiry, safe relative
//! paths, constant-time MAC comparison, and bounded HTTP `Range` slicing.

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum bytes served in a single `srx-media://` range response (`4 MiB`).
pub const MAX_MEDIA_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum addressable file size for a `srx-media://` grant (`512 MiB`).
pub const MAX_MEDIA_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MEDIA_PATH_BYTES: usize = 1_024;
const MAX_MIME_TYPE_BYTES: usize = 128;

/// Scoped per-file capability grant for `srx-media://<token_id>/<rel_path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaCapabilityToken {
    pub token_id: String,
    pub canonical_rel_path: String,
    pub mime_type: String,
    pub file_len: u64,
    pub expires_at_ns: u64,
    pub mac: [u8; 32],
}

/// Inclusive byte range verified against file length and chunk caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaByteRange {
    pub start: u64,
    pub end_inclusive: u64,
}

/// Validated response slice returned by [`MediaStreamRegistry::serve_slice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRangeResponse {
    pub canonical_rel_path: String,
    pub mime_type: String,
    pub range: MediaByteRange,
    pub total_len: u64,
    pub content_range_header: String,
    pub bytes: Vec<u8>,
}

/// Errors returned by [`MediaStreamRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MediaStreamError {
    #[error("unsafe or absolute media path: {path}")]
    UnsafePath { path: String },
    #[error("invalid srx-media:// URI")]
    InvalidUri,
    #[error("invalid media MIME type")]
    InvalidMimeType,
    #[error("capability token scope mismatch")]
    ScopeMismatch,
    #[error("capability token MAC verification failed")]
    InvalidMac,
    #[error("capability token expired")]
    Expired,
    #[error("media file length exceeds {MAX_MEDIA_FILE_BYTES} bytes")]
    FileTooLarge,
    #[error("invalid byte range header: {header}")]
    InvalidRange { header: String },
    #[error("requested range exceeds chunk cap ({MAX_MEDIA_CHUNK_BYTES} bytes)")]
    ChunkTooLarge,
}

/// Issues and verifies scoped `srx-media://` capability tokens without filesystem traversal.
#[derive(Clone)]
pub struct MediaStreamRegistry {
    signing_key: [u8; 32],
    next_id: u64,
}

impl std::fmt::Debug for MediaStreamRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaStreamRegistry")
            .field("signing_key", &"[REDACTED]")
            .field("next_id", &self.next_id)
            .finish()
    }
}

impl Drop for MediaStreamRegistry {
    fn drop(&mut self) {
        self.signing_key.fill(0);
        std::hint::black_box(&self.signing_key);
    }
}

impl MediaStreamRegistry {
    /// Creates a new registry bound to a secret 32-byte signing key.
    pub fn new(signing_key: [u8; 32]) -> Self {
        Self {
            signing_key,
            next_id: 1,
        }
    }

    /// Issues a scoped capability token pinned to one safe relative file path.
    pub fn issue_token(
        &mut self,
        rel_path: &str,
        mime_type: &str,
        file_len: u64,
        expires_at_ns: u64,
    ) -> Result<MediaCapabilityToken, MediaStreamError> {
        if self.signing_key == [0u8; 32] {
            return Err(MediaStreamError::InvalidMac);
        }
        validate_safe_rel_path(rel_path)?;
        validate_mime_type(mime_type)?;
        if file_len > MAX_MEDIA_FILE_BYTES {
            return Err(MediaStreamError::FileTooLarge);
        }
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(MediaStreamError::ScopeMismatch)?;
        let token_id = format!("m{}", self.next_id);
        self.next_id = next;
        let mac = compute_token_mac(
            &self.signing_key,
            &token_id,
            rel_path,
            mime_type,
            file_len,
            expires_at_ns,
        );
        Ok(MediaCapabilityToken {
            token_id,
            canonical_rel_path: rel_path.to_owned(),
            mime_type: mime_type.to_owned(),
            file_len,
            expires_at_ns,
            mac,
        })
    }

    /// Verifies URI, token scope, constant-time MAC, expiry, and bounded HTTP `Range`.
    pub fn serve_slice(
        &self,
        uri: &str,
        token: &MediaCapabilityToken,
        range_header: &str,
        now_ns: u64,
        file_bytes: &[u8],
    ) -> Result<MediaRangeResponse, MediaStreamError> {
        if self.signing_key == [0u8; 32] {
            return Err(MediaStreamError::InvalidMac);
        }
        let Some(rest) = uri.strip_prefix("srx-media://") else {
            return Err(MediaStreamError::InvalidUri);
        };
        let Some((uri_token_id, uri_path)) = rest.split_once('/') else {
            return Err(MediaStreamError::InvalidUri);
        };
        if uri_token_id.is_empty()
            || uri_token_id
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(MediaStreamError::InvalidUri);
        }
        validate_safe_rel_path(uri_path)?;
        validate_mime_type(&token.mime_type)?;
        if token.file_len > MAX_MEDIA_FILE_BYTES {
            return Err(MediaStreamError::FileTooLarge);
        }
        if uri_token_id != token.token_id || uri_path != token.canonical_rel_path {
            return Err(MediaStreamError::ScopeMismatch);
        }
        if now_ns >= token.expires_at_ns {
            return Err(MediaStreamError::Expired);
        }
        let expected_mac = compute_token_mac(
            &self.signing_key,
            &token.token_id,
            &token.canonical_rel_path,
            &token.mime_type,
            token.file_len,
            token.expires_at_ns,
        );
        if !ct_eq_32(&expected_mac, &token.mac) {
            return Err(MediaStreamError::InvalidMac);
        }
        if (file_bytes.len() as u64) != token.file_len {
            return Err(MediaStreamError::ScopeMismatch);
        }

        let total_len = token.file_len;
        let range = parse_range_header(range_header, total_len)?;
        let len = range
            .end_inclusive
            .saturating_sub(range.start)
            .saturating_add(1);
        if len > MAX_MEDIA_CHUNK_BYTES as u64 {
            return Err(MediaStreamError::ChunkTooLarge);
        }
        let start = usize::try_from(range.start).map_err(|_| MediaStreamError::InvalidRange {
            header: range_header.to_owned(),
        })?;
        let end_u64 =
            range
                .end_inclusive
                .checked_add(1)
                .ok_or_else(|| MediaStreamError::InvalidRange {
                    header: range_header.to_owned(),
                })?;
        let end = usize::try_from(end_u64).map_err(|_| MediaStreamError::InvalidRange {
            header: range_header.to_owned(),
        })?;
        let bytes = file_bytes
            .get(start..end)
            .ok_or_else(|| MediaStreamError::InvalidRange {
                header: range_header.to_owned(),
            })?
            .to_vec();
        let content_range_header =
            format!("bytes {}-{}/{total_len}", range.start, range.end_inclusive);
        Ok(MediaRangeResponse {
            canonical_rel_path: token.canonical_rel_path.clone(),
            mime_type: token.mime_type.clone(),
            range,
            total_len,
            content_range_header,
            bytes,
        })
    }
}

/// Parses a single `bytes=start-end` HTTP Range header bounded by `file_len`.
pub fn parse_range_header(header: &str, file_len: u64) -> Result<MediaByteRange, MediaStreamError> {
    if file_len == 0
        || header
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(MediaStreamError::InvalidRange {
            header: header.to_owned(),
        });
    }
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Err(MediaStreamError::InvalidRange {
            header: header.to_owned(),
        });
    };
    if spec.contains(',') {
        return Err(MediaStreamError::InvalidRange {
            header: header.to_owned(),
        });
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return Err(MediaStreamError::InvalidRange {
            header: header.to_owned(),
        });
    };
    if start_s.starts_with('+') || end_s.starts_with('+') {
        return Err(MediaStreamError::InvalidRange {
            header: header.to_owned(),
        });
    }
    let (start, end_inclusive) = if start_s.is_empty() && !end_s.is_empty() {
        let suffix = end_s
            .parse::<u64>()
            .map_err(|_| MediaStreamError::InvalidRange {
                header: header.to_owned(),
            })?;
        if suffix == 0 {
            return Err(MediaStreamError::InvalidRange {
                header: header.to_owned(),
            });
        }
        let s = file_len.saturating_sub(suffix);
        (s, file_len - 1)
    } else {
        let s = start_s
            .parse::<u64>()
            .map_err(|_| MediaStreamError::InvalidRange {
                header: header.to_owned(),
            })?;
        let e = if end_s.is_empty() {
            file_len - 1
        } else {
            end_s
                .parse::<u64>()
                .map_err(|_| MediaStreamError::InvalidRange {
                    header: header.to_owned(),
                })?
                .min(file_len - 1)
        };
        (s, e)
    };
    if start >= file_len || start > end_inclusive {
        return Err(MediaStreamError::InvalidRange {
            header: header.to_owned(),
        });
    }
    Ok(MediaByteRange {
        start,
        end_inclusive,
    })
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_invisible_format(ch: char) -> bool {
    crate::workspace::is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim();
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}

fn is_active_web_mime(mime: &str) -> bool {
    matches!(
        mime.to_ascii_lowercase().as_str(),
        "text/html"
            | "image/svg+xml"
            | "application/xhtml+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/xml"
            | "application/xml"
    )
}

fn validate_mime_type(mime: &str) -> Result<(), MediaStreamError> {
    if mime.is_empty()
        || mime.len() > MAX_MIME_TYPE_BYTES
        || !mime.is_ascii()
        || mime.contains(';')
        || mime.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MediaStreamError::InvalidMimeType);
    }
    let Some((kind, sub)) = mime.split_once('/') else {
        return Err(MediaStreamError::InvalidMimeType);
    };
    if kind.is_empty() || sub.is_empty() || sub.contains('/') {
        return Err(MediaStreamError::InvalidMimeType);
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    if !kind.chars().all(valid_char) || !sub.chars().all(valid_char) {
        return Err(MediaStreamError::InvalidMimeType);
    }
    if is_active_web_mime(mime) {
        return Err(MediaStreamError::InvalidMimeType);
    }
    Ok(())
}

fn validate_safe_rel_path(path: &str) -> Result<(), MediaStreamError> {
    if path.is_empty()
        || path.len() > MAX_MEDIA_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
        || path.contains('?')
        || path.contains('#')
        || path.contains('%')
        || path
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        || path.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.ends_with('.')
                || seg.ends_with(' ')
                || is_windows_reserved_name(seg)
        })
    {
        return Err(MediaStreamError::UnsafePath {
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn compute_token_mac(
    key: &[u8; 32],
    token_id: &str,
    rel_path: &str,
    mime_type: &str,
    file_len: u64,
    expires_at_ns: u64,
) -> [u8; 32] {
    // RFC 2104 HMAC-SHA256 using workspace sha2 (zero extra crate dependencies).
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(b"srx.media.cap.v1\0");
    for field in [token_id, rel_path, mime_type] {
        inner.update((field.len() as u64).to_le_bytes());
        inner.update(field.as_bytes());
    }
    inner.update(file_len.to_le_bytes());
    inner.update(expires_at_ns.to_le_bytes());
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod media_hardening_tests {
    use super::*;

    #[test]
    fn rejects_active_web_mimes_percent_encoding_invisibles_and_reserved_paths() {
        let mut reg = MediaStreamRegistry::new([0x42; 32]);
        for bad_mime in [
            "text/html",
            "TEXT/HTML",
            "image/svg+xml",
            "application/javascript",
            "application/xhtml+xml",
        ] {
            assert!(matches!(
                reg.issue_token("assets/file.bin", bad_mime, 16, 1_000),
                Err(MediaStreamError::InvalidMimeType)
            ));
        }
        for bad_path in [
            "assets/%2e%2e/secret.mp4",
            "assets/CON.mp4",
            "assets/clip.mp4.",
            "assets/clip\u{200B}.mp4",
            "assets/clip\u{E0001}.mp4",
        ] {
            assert!(matches!(
                reg.issue_token(bad_path, "video/mp4", 16, 1_000),
                Err(MediaStreamError::UnsafePath { .. })
            ));
        }
        assert!(parse_range_header("bytes=0-3\u{200B}", 16).is_err());
    }
}
