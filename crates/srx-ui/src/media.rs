//! Capability-grant `srx-media://` byte-range stream protocol (`FF-052`).
//!
//! Enforces scoped per-file HMAC-SHA256 capability tokens, expiry, safe relative
//! paths, constant-time MAC comparison, and bounded HTTP `Range` slicing.

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path};
use thiserror::Error;

/// Maximum bytes served in a single `srx-media://` range response (`4 MiB`).
pub const MAX_MEDIA_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum addressable file size for a `srx-media://` grant (`512 MiB`).
pub const MAX_MEDIA_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum compressed local raster input size decoded in-process (`10 MiB`, Wave 3).
pub const MAX_RASTER_INPUT_BYTES: usize = 10 * 1024 * 1024;
/// Maximum base64-encoded character length corresponding to [`MAX_RASTER_INPUT_BYTES`].
pub const MAX_RASTER_BASE64_BYTES: usize = MAX_RASTER_INPUT_BYTES.div_ceil(3) * 4;
/// Maximum decoded local raster edge length after aspect-preserving downscale (`2048 px`).
pub const MAX_RASTER_DECODED_DIM: u32 = 2_048;
/// Maximum decoded local raster RGBA8 footprint per image (`16 MiB`).
pub const MAX_RASTER_DECODED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum compressed Tier A viewport PNG frame bytes decoded in-process (`2 MiB`).
pub const MAX_VIEWPORT_PNG_BYTES: usize = 2 * 1024 * 1024;
/// Maximum decoded Tier A viewport PNG edge length (`4096 px`).
pub const MAX_VIEWPORT_PNG_DIM: u32 = 4_096;
/// Maximum decoded Tier A viewport RGBA8 footprint (`64 MiB`).
const MAX_VIEWPORT_PNG_DECODED_BYTES: usize =
    (MAX_VIEWPORT_PNG_DIM as usize) * (MAX_VIEWPORT_PNG_DIM as usize) * 4;
/// Standard 8-byte PNG signature.
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
/// Shared decoded local raster LRU cache byte cap (`32 MiB`, Wave 3).
pub const MAX_RASTER_CACHE_BYTES: usize = 32 * 1024 * 1024;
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
    #[error("unsafe SVG payload rejected")]
    UnsafeSvg,
    #[error("local raster input exceeds {MAX_RASTER_INPUT_BYTES} bytes: {bytes}")]
    RasterTooLarge { bytes: usize },
    #[error("unsupported local raster format (allowed: png, jpeg, webp)")]
    UnsupportedRasterFormat,
    #[error("local raster decode failed: {detail}")]
    RasterDecodeFailed { detail: String },
}

/// EXIF-stripped RGBA8 local raster frame bounded to `<= 2048x2048` (`<= 16 MiB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRasterImage {
    pub width: u32,
    pub height: u32,
    pub rgba8: Vec<u8>,
    pub byte_len: usize,
    pub source_blake3: [u8; 32],
}

/// Decodes local PNG, JPEG, or WebP bytes off the UI thread with strict pixel and memory caps.
///
/// Strips EXIF and auxiliary metadata by returning pure RGBA8 pixel buffers.
pub fn decode_local_raster_bounded(
    raw_bytes: &[u8],
) -> Result<DecodedRasterImage, MediaStreamError> {
    use image::imageops::FilterType;
    use image::{ImageFormat, ImageReader, Limits};
    use std::io::Cursor;

    if raw_bytes.is_empty() {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "empty image bytes".to_owned(),
        });
    }
    if raw_bytes.len() > MAX_RASTER_INPUT_BYTES {
        return Err(MediaStreamError::RasterTooLarge {
            bytes: raw_bytes.len(),
        });
    }
    let mut reader = ImageReader::new(Cursor::new(raw_bytes))
        .with_guessed_format()
        .map_err(|e| MediaStreamError::RasterDecodeFailed {
            detail: e.to_string(),
        })?;
    match reader.format() {
        Some(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP) => {}
        _ => return Err(MediaStreamError::UnsupportedRasterFormat),
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(8_192);
    limits.max_image_height = Some(8_192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);

    let decoded = reader
        .decode()
        .map_err(|e| MediaStreamError::RasterDecodeFailed {
            detail: e.to_string(),
        })?;
    let bounded =
        if decoded.width() > MAX_RASTER_DECODED_DIM || decoded.height() > MAX_RASTER_DECODED_DIM {
            decoded.resize(
                MAX_RASTER_DECODED_DIM,
                MAX_RASTER_DECODED_DIM,
                FilterType::Triangle,
            )
        } else {
            decoded
        };
    let rgba = bounded.into_rgba8();
    let width = rgba.width();
    let height = rgba.height();
    let rgba8 = rgba.into_raw();
    let byte_len = rgba8.len();
    if byte_len > MAX_RASTER_DECODED_BYTES {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: format!("decoded RGBA8 exceeds cap: {byte_len} bytes"),
        });
    }
    let source_blake3 = *blake3::hash(raw_bytes).as_bytes();
    Ok(DecodedRasterImage {
        width,
        height,
        rgba8,
        byte_len,
        source_blake3,
    })
}

/// Safely decodes a bounded Tier A browser viewport PNG frame (`<= 2 MiB` input, `<= 4096x4096`).
///
/// Returns `None` when bytes are empty, exceed [`MAX_VIEWPORT_PNG_BYTES`], lack the 8-byte PNG
/// signature, exceed [`MAX_VIEWPORT_PNG_DIM`], or fail decoding.
#[must_use]
pub fn decode_viewport_png_rgba(png_bytes: &[u8]) -> Option<DecodedRasterImage> {
    use image::{ImageFormat, ImageReader, Limits};
    use std::io::Cursor;

    if png_bytes.is_empty() || png_bytes.len() > MAX_VIEWPORT_PNG_BYTES {
        return None;
    }
    if !png_bytes.starts_with(PNG_SIGNATURE) {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(png_bytes), ImageFormat::Png);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_VIEWPORT_PNG_DIM);
    limits.max_image_height = Some(MAX_VIEWPORT_PNG_DIM);
    limits.max_alloc = Some(128 * 1024 * 1024);
    reader.limits(limits);

    let decoded = reader.decode().ok()?;
    let rgba = decoded.into_rgba8();
    let width = rgba.width();
    let height = rgba.height();
    if width == 0 || height == 0 || width > MAX_VIEWPORT_PNG_DIM || height > MAX_VIEWPORT_PNG_DIM {
        return None;
    }
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    let rgba8 = rgba.into_raw();
    let byte_len = rgba8.len();
    if byte_len != expected || byte_len > MAX_VIEWPORT_PNG_DECODED_BYTES {
        return None;
    }
    let source_blake3 = *blake3::hash(png_bytes).as_bytes();
    Some(DecodedRasterImage {
        width,
        height,
        rgba8,
        byte_len,
        source_blake3,
    })
}

/// Decodes standard padded RFC 4648 base64 into raw bytes with strict validation.
pub fn decode_base64_std(input: &str) -> Result<Vec<u8>, MediaStreamError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "invalid base64 length".to_owned(),
        });
    }
    if bytes.len() > MAX_RASTER_BASE64_BYTES {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: format!("base64 input exceeds {MAX_RASTER_BASE64_BYTES} byte cap"),
        });
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let pad_count = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad_count > 2 || (pad_count > 0 && !is_last) {
            return Err(MediaStreamError::RasterDecodeFailed {
                detail: "invalid base64 padding".to_owned(),
            });
        }
        let v0 = val(chunk[0]).ok_or_else(|| MediaStreamError::RasterDecodeFailed {
            detail: "invalid base64 character".to_owned(),
        })?;
        let v1 = val(chunk[1]).ok_or_else(|| MediaStreamError::RasterDecodeFailed {
            detail: "invalid base64 character".to_owned(),
        })?;
        out.push((v0 << 2) | (v1 >> 4));
        if pad_count < 2 {
            let v2 = val(chunk[2]).ok_or_else(|| MediaStreamError::RasterDecodeFailed {
                detail: "invalid base64 character".to_owned(),
            })?;
            if pad_count == 1 && (v2 & 0x03) != 0 {
                return Err(MediaStreamError::RasterDecodeFailed {
                    detail: "non-canonical base64 trailing bits".to_owned(),
                });
            }
            out.push((v1 << 4) | (v2 >> 2));
            if pad_count == 0 {
                let v3 = val(chunk[3]).ok_or_else(|| MediaStreamError::RasterDecodeFailed {
                    detail: "invalid base64 character".to_owned(),
                })?;
                out.push((v2 << 6) | v3);
            }
        } else if (v1 & 0x0F) != 0 {
            return Err(MediaStreamError::RasterDecodeFailed {
                detail: "non-canonical base64 trailing bits".to_owned(),
            });
        }
    }
    Ok(out)
}

/// Verifies length + BLAKE3 digest and decodes a `CMD_MEDIA_RENDER_PREVIEW` inline PNG response.
pub fn decode_daemon_media_preview_png(
    resp: &srx_proto::MediaRenderPreviewResp,
) -> Result<DecodedRasterImage, MediaStreamError> {
    if resp.os_handoff_required {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "media requires OS handoff".to_owned(),
        });
    }
    if resp.png_bytes == 0 || (resp.png_bytes as usize) > MAX_RASTER_INPUT_BYTES {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: format!("PNG byte length must be in 1..={MAX_RASTER_INPUT_BYTES}"),
        });
    }
    let Some(b64) = resp.png_base64.as_deref() else {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "daemon omitted inline png_base64 payload".to_owned(),
        });
    };
    if b64.len() > MAX_RASTER_BASE64_BYTES {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: format!("base64 input exceeds {MAX_RASTER_BASE64_BYTES} byte cap"),
        });
    }
    if resp.blake3_hex.len() != 64
        || !resp
            .blake3_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "invalid lowercase 64-hex BLAKE3 digest".to_owned(),
        });
    }
    let mut expected_digest = [0u8; 32];
    let hex_bytes = resp.blake3_hex.as_bytes();
    for (idx, slot) in expected_digest.iter_mut().enumerate() {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            _ => b - b'a' + 10,
        };
        *slot = (nibble(hex_bytes[idx * 2]) << 4) | nibble(hex_bytes[idx * 2 + 1]);
    }
    let png_bytes = decode_base64_std(b64)?;
    if png_bytes.len() != resp.png_bytes as usize {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: format!(
                "PNG byte length mismatch: expected {}, got {}",
                resp.png_bytes,
                png_bytes.len()
            ),
        });
    }
    let actual_digest = *blake3::hash(&png_bytes).as_bytes();
    if !ct_eq_32(&actual_digest, &expected_digest) {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "PNG BLAKE3 digest mismatch".to_owned(),
        });
    }
    if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: "media preview payload is not a PNG image".to_owned(),
        });
    }
    let decoded = decode_local_raster_bounded(&png_bytes)?;
    if resp.width > 0
        && resp.height > 0
        && (decoded.width != resp.width || decoded.height != resp.height)
    {
        return Err(MediaStreamError::RasterDecodeFailed {
            detail: format!(
                "PNG dimension mismatch: expected {}x{}, got {}x{}",
                resp.width, resp.height, decoded.width, decoded.height
            ),
        });
    }
    Ok(decoded)
}

/// Shared LRU cache for decoded local rasters capped at [`MAX_RASTER_CACHE_BYTES`] (`32 MiB`).
#[derive(Debug, Clone)]
pub struct RasterLruCache {
    entries: std::collections::BTreeMap<String, DecodedRasterImage>,
    order: std::collections::VecDeque<String>,
    total_bytes: usize,
    cap_bytes: usize,
    evictions_total: u64,
}

impl Default for RasterLruCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RasterLruCache {
    /// Creates an empty LRU cache capped at [`MAX_RASTER_CACHE_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_cap_bytes(MAX_RASTER_CACHE_BYTES)
    }

    /// Creates an empty LRU cache capped at `cap_bytes`.
    #[must_use]
    pub fn with_cap_bytes(cap_bytes: usize) -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
            order: std::collections::VecDeque::new(),
            total_bytes: 0,
            cap_bytes,
            evictions_total: 0,
        }
    }

    /// Inserts a decoded raster, evicting least-recently-used entries until within cap.
    /// Returns `false` if the single image exceeds `cap_bytes`.
    pub fn insert(&mut self, key: String, image: DecodedRasterImage) -> bool {
        if image.byte_len > self.cap_bytes {
            return false;
        }
        let _ = self.evict(&key);
        while self.total_bytes.saturating_add(image.byte_len) > self.cap_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.byte_len);
                self.evictions_total = self.evictions_total.saturating_add(1);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(image.byte_len);
        self.order.push_back(key.clone());
        self.entries.insert(key, image);
        true
    }

    /// Retrieves a cached raster and promotes it to most-recently-used.
    pub fn get(&mut self, key: &str) -> Option<&DecodedRasterImage> {
        if !self.entries.contains_key(key) {
            return None;
        }
        if let Some(pos) = self.order.iter().position(|k| k == key)
            && let Some(k) = self.order.remove(pos)
        {
            self.order.push_back(k);
        }
        self.entries.get(key)
    }

    /// Looks up a cached raster without updating recency order.
    #[must_use]
    pub fn peek(&self, key: &str) -> Option<&DecodedRasterImage> {
        self.entries.get(key)
    }

    /// Evicts a single cached raster (e.g. when its preview closes).
    pub fn evict(&mut self, key: &str) -> bool {
        if let Some(removed) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.byte_len);
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                let _ = self.order.remove(pos);
            }
            return true;
        }
        false
    }

    /// Drops all cached decoded rasters.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.total_bytes = 0;
    }

    /// Returns total RGBA8 bytes currently cached.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the number of cached images.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no decoded images are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns total LRU evictions triggered by cap pressure.
    #[must_use]
    pub const fn evictions_total(&self) -> u64 {
        self.evictions_total
    }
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
        if uri_token_id.is_empty() || uri_token_id.chars().any(char::is_control) {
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

    /// Streams one bounded HTTP `Range` from disk using `O_NOFOLLOW` and `pread` (`<= 4 MiB` in RAM).
    pub fn serve_file_range(
        &self,
        uri: &str,
        token: &MediaCapabilityToken,
        range_header: &str,
        now_ns: u64,
        root_dir: &Path,
    ) -> Result<MediaRangeResponse, MediaStreamError> {
        self.verify_token_for_uri(uri, token, now_ns)?;
        let range = parse_range_header(range_header, token.file_len)?;
        let len_u64 = range
            .end_inclusive
            .saturating_sub(range.start)
            .saturating_add(1);
        if len_u64 > MAX_MEDIA_CHUNK_BYTES as u64 {
            return Err(MediaStreamError::ChunkTooLarge);
        }
        let len = usize::try_from(len_u64).map_err(|_| MediaStreamError::InvalidRange {
            header: range_header.to_owned(),
        })?;
        let rel = Path::new(&token.canonical_rel_path);
        let mut cursor = root_dir.to_path_buf();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    cursor.push(seg);
                    let meta = fs::symlink_metadata(&cursor).map_err(|_| {
                        MediaStreamError::UnsafePath {
                            path: token.canonical_rel_path.clone(),
                        }
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(MediaStreamError::UnsafePath {
                            path: token.canonical_rel_path.clone(),
                        });
                    }
                }
                _ => {
                    return Err(MediaStreamError::UnsafePath {
                        path: token.canonical_rel_path.clone(),
                    });
                }
            }
        }
        let file = srx_sys::open_regular_read_nofollow(&cursor).map_err(|_| {
            MediaStreamError::UnsafePath {
                path: token.canonical_rel_path.clone(),
            }
        })?;
        let open_meta = file.metadata().map_err(|_| MediaStreamError::UnsafePath {
            path: token.canonical_rel_path.clone(),
        })?;
        if !open_meta.file_type().is_file() || open_meta.len() != token.file_len {
            return Err(MediaStreamError::ScopeMismatch);
        }
        let mut bytes = vec![0u8; len];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.read_exact_at(&mut bytes, range.start).map_err(|_| {
                MediaStreamError::InvalidRange {
                    header: range_header.to_owned(),
                }
            })?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = file;
            file.seek(SeekFrom::Start(range.start)).map_err(|_| {
                MediaStreamError::InvalidRange {
                    header: range_header.to_owned(),
                }
            })?;
            file.read_exact(&mut bytes)
                .map_err(|_| MediaStreamError::InvalidRange {
                    header: range_header.to_owned(),
                })?;
        }
        let content_range_header = format!(
            "bytes {}-{}/{}",
            range.start, range.end_inclusive, token.file_len
        );
        Ok(MediaRangeResponse {
            canonical_rel_path: token.canonical_rel_path.clone(),
            mime_type: token.mime_type.clone(),
            range,
            total_len: token.file_len,
            content_range_header,
            bytes,
        })
    }

    fn verify_token_for_uri(
        &self,
        uri: &str,
        token: &MediaCapabilityToken,
        now_ns: u64,
    ) -> Result<(), MediaStreamError> {
        if self.signing_key == [0u8; 32] {
            return Err(MediaStreamError::InvalidMac);
        }
        let Some(rest) = uri.strip_prefix("srx-media://") else {
            return Err(MediaStreamError::InvalidUri);
        };
        let Some((uri_token_id, uri_path)) = rest.split_once('/') else {
            return Err(MediaStreamError::InvalidUri);
        };
        if uri_token_id.is_empty() || uri_token_id.chars().any(char::is_control) {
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
        Ok(())
    }
}

/// Validates and returns an SVG payload with active scripting and external URIs rejected.
pub fn sanitize_svg_strict(raw_svg: &str) -> Result<String, MediaStreamError> {
    let trimmed = raw_svg.trim();
    if trimmed.is_empty() {
        return Err(MediaStreamError::UnsafeSvg);
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains("<svg") {
        return Err(MediaStreamError::UnsafeSvg);
    }
    const FORBIDDEN_MARKERS: &[&str] = &[
        "<script",
        "<foreignobject",
        "javascript:",
        "vbscript:",
        "onload=",
        "onerror=",
        "onclick=",
        "onmouseover=",
        "onfocus=",
        "onanimationstart=",
    ];
    if FORBIDDEN_MARKERS.iter().any(|m| lower.contains(m)) {
        return Err(MediaStreamError::UnsafeSvg);
    }
    if (lower.contains("href=") || lower.contains("xlink:href="))
        && (lower.contains("http://") || lower.contains("https://"))
    {
        return Err(MediaStreamError::UnsafeSvg);
    }
    Ok(trimmed.to_owned())
}

/// Parses a single `bytes=start-end` HTTP Range header bounded by `file_len`.
pub fn parse_range_header(header: &str, file_len: u64) -> Result<MediaByteRange, MediaStreamError> {
    if file_len == 0 {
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
    let lower = mime.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/ecmascript"
            | "text/ecmascript"
            | "application/x-javascript"
            | "text/xml"
            | "application/xml"
            | "text/css"
            | "application/x-shockwave-flash"
    ) {
        return Err(MediaStreamError::InvalidMimeType);
    }
    Ok(())
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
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
        || path.chars().any(srx_proto::is_invisible_or_control)
        || path.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.ends_with('.')
                || seg.ends_with(' ')
                || is_windows_reserved_device_name(seg)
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
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn serve_file_range_uses_pread_rejects_symlinks_drift_and_oversized_chunk() {
        let dir = std::env::temp_dir().join(format!("srx-media-pread-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("assets");
        fs::create_dir_all(&sub).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let file_path = sub.join("clip.bin");
        let mut f = fs::File::create(&file_path).unwrap_or_else(|e| panic!("create: {e}"));
        let data = b"0123456789abcdef";
        f.write_all(data).unwrap_or_else(|e| panic!("write: {e}"));
        drop(f);

        let mut reg = MediaStreamRegistry::new([0x33u8; 32]);
        let tok = reg
            .issue_token(
                "assets/clip.bin",
                "application/octet-stream",
                data.len() as u64,
                1_000,
            )
            .unwrap_or_else(|e| panic!("issue: {e}"));
        let uri = format!("srx-media://{}/{}", tok.token_id, tok.canonical_rel_path);
        let resp = reg
            .serve_file_range(&uri, &tok, "bytes=4-9", 500, &dir)
            .unwrap_or_else(|e| panic!("serve_file_range: {e}"));
        assert_eq!(resp.bytes, b"456789");
        assert_eq!(resp.content_range_header, "bytes 4-9/16");

        // File length drift fails closed.
        let tok_bad_len = reg
            .issue_token("assets/clip.bin", "application/octet-stream", 99, 1_000)
            .unwrap_or_else(|e| panic!("issue drift: {e}"));
        let uri_drift = format!(
            "srx-media://{}/{}",
            tok_bad_len.token_id, tok_bad_len.canonical_rel_path
        );
        assert_eq!(
            reg.serve_file_range(&uri_drift, &tok_bad_len, "bytes=0-3", 500, &dir),
            Err(MediaStreamError::ScopeMismatch)
        );

        #[cfg(unix)]
        {
            let link_path = sub.join("link.bin");
            std::os::unix::fs::symlink(&file_path, &link_path)
                .unwrap_or_else(|e| panic!("symlink: {e}"));
            let tok_link = reg
                .issue_token(
                    "assets/link.bin",
                    "application/octet-stream",
                    data.len() as u64,
                    1_000,
                )
                .unwrap_or_else(|e| panic!("issue link: {e}"));
            let uri_link = format!(
                "srx-media://{}/{}",
                tok_link.token_id, tok_link.canonical_rel_path
            );
            assert!(matches!(
                reg.serve_file_range(&uri_link, &tok_link, "bytes=0-3", 500, &dir),
                Err(MediaStreamError::UnsafePath { .. })
            ));
        }

        // > 4 MiB chunk cap fails closed.
        let big = (MAX_MEDIA_CHUNK_BYTES as u64) + 1024;
        let tok_big = reg
            .issue_token("assets/clip.bin", "application/octet-stream", big, 1_000)
            .unwrap_or_else(|e| panic!("issue big: {e}"));
        let uri_big = format!(
            "srx-media://{}/{}",
            tok_big.token_id, tok_big.canonical_rel_path
        );
        assert_eq!(
            reg.serve_file_range(
                &uri_big,
                &tok_big,
                &format!("bytes=0-{MAX_MEDIA_CHUNK_BYTES}"),
                500,
                &dir
            ),
            Err(MediaStreamError::ChunkTooLarge)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_svg_strict_accepts_clean_and_rejects_active_or_external() {
        let clean = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>"#;
        assert!(sanitize_svg_strict(clean).is_ok());
        assert_eq!(
            sanitize_svg_strict("<svg><script>alert(1)</script></svg>"),
            Err(MediaStreamError::UnsafeSvg)
        );
        assert_eq!(
            sanitize_svg_strict("<svg><foreignObject/></svg>"),
            Err(MediaStreamError::UnsafeSvg)
        );
        assert_eq!(
            sanitize_svg_strict(r#"<svg onload="alert(1)"></svg>"#),
            Err(MediaStreamError::UnsafeSvg)
        );
        assert_eq!(
            sanitize_svg_strict(r#"<svg><image href="https://evil.example/x.png"/></svg>"#),
            Err(MediaStreamError::UnsafeSvg)
        );
    }

    fn encode_test_image(w: u32, h: u32, format: image::ImageFormat) -> Vec<u8> {
        let img = image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
            w,
            h,
            image::Rgba([24, 140, 220, 255]),
        ));
        let mut buf = std::io::Cursor::new(Vec::new());
        img.write_to(&mut buf, format)
            .unwrap_or_else(|e| panic!("encode {format:?}: {e}"));
        buf.into_inner()
    }

    #[test]
    fn decode_local_raster_bounded_supports_png_jpeg_webp_and_enforces_caps() {
        let png = encode_test_image(16, 12, image::ImageFormat::Png);
        let decoded_png =
            decode_local_raster_bounded(&png).unwrap_or_else(|e| panic!("png decode: {e}"));
        assert_eq!((decoded_png.width, decoded_png.height), (16, 12));
        assert_eq!(decoded_png.byte_len, 16 * 12 * 4);
        assert_eq!(decoded_png.source_blake3, *blake3::hash(&png).as_bytes());

        let jpg = encode_test_image(16, 12, image::ImageFormat::Jpeg);
        let decoded_jpg =
            decode_local_raster_bounded(&jpg).unwrap_or_else(|e| panic!("jpeg decode: {e}"));
        assert_eq!((decoded_jpg.width, decoded_jpg.height), (16, 12));

        let webp = encode_test_image(16, 12, image::ImageFormat::WebP);
        let decoded_webp =
            decode_local_raster_bounded(&webp).unwrap_or_else(|e| panic!("webp decode: {e}"));
        assert_eq!((decoded_webp.width, decoded_webp.height), (16, 12));

        // Oversized input (> 10 MiB) rejected before decode.
        let huge = vec![0u8; MAX_RASTER_INPUT_BYTES + 1];
        assert!(matches!(
            decode_local_raster_bounded(&huge),
            Err(MediaStreamError::RasterTooLarge { .. })
        ));

        // SVG / non-raster rejected.
        assert_eq!(
            decode_local_raster_bounded(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
            Err(MediaStreamError::UnsupportedRasterFormat)
        );

        // Downscales 2400x1200 to <= 2048x2048 preserving aspect ratio.
        let wide_png = encode_test_image(2400, 1200, image::ImageFormat::Png);
        let scaled =
            decode_local_raster_bounded(&wide_png).unwrap_or_else(|e| panic!("scale decode: {e}"));
        assert!(scaled.width <= MAX_RASTER_DECODED_DIM);
        assert!(scaled.height <= MAX_RASTER_DECODED_DIM);
        assert!(scaled.byte_len <= MAX_RASTER_DECODED_BYTES);
        assert_eq!((scaled.width, scaled.height), (2048, 1024));
    }

    #[test]
    fn raster_lru_cache_evicts_oldest_under_cap_and_on_close() {
        let mk = |byte_len: usize| DecodedRasterImage {
            width: 4,
            height: 4,
            rgba8: vec![0u8; byte_len],
            byte_len,
            source_blake3: [0u8; 32],
        };
        let mut cache = RasterLruCache::with_cap_bytes(100);
        assert!(!cache.insert("too-big".to_owned(), mk(101)));
        assert!(cache.is_empty());

        assert!(cache.insert("a".to_owned(), mk(40)));
        assert!(cache.insert("b".to_owned(), mk(40)));
        assert_eq!(cache.total_bytes(), 80);
        // Touch "a" so "b" becomes LRU.
        assert!(cache.get("a").is_some());
        assert!(cache.insert("c".to_owned(), mk(40)));
        assert_eq!(cache.total_bytes(), 80);
        assert_eq!(cache.evictions_total(), 1);
        assert!(cache.peek("a").is_some());
        assert!(cache.peek("b").is_none());
        assert!(cache.peek("c").is_some());

        assert!(cache.evict("a"));
        assert!(!cache.evict("missing"));
        assert_eq!(cache.total_bytes(), 40);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.total_bytes(), 0);
    }

    #[test]
    fn decode_daemon_media_preview_png_validates_base64_length_and_blake3() {
        let b64_encode = |input: &[u8]| -> String {
            const TBL: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            let (chunks, rem) = input.as_chunks::<3>();
            for c in chunks {
                let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
                out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
                out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
                out.push(TBL[((n >> 6) & 0x3F) as usize] as char);
                out.push(TBL[(n & 0x3F) as usize] as char);
            }
            match rem.len() {
                1 => {
                    let n = u32::from(rem[0]) << 16;
                    out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
                    out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
                    out.push_str("==");
                }
                2 => {
                    let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
                    out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
                    out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
                    out.push(TBL[((n >> 6) & 0x3F) as usize] as char);
                    out.push('=');
                }
                _ => {}
            }
            out
        };

        let png = encode_test_image(4, 4, image::ImageFormat::Png);
        let digest = blake3::hash(&png).to_hex().to_string();
        let valid_resp = srx_proto::MediaRenderPreviewResp {
            rel_path: "logo.svg".to_owned(),
            format: "svg".to_owned(),
            width: 4,
            height: 4,
            png_bytes: png.len() as u32,
            png_base64: Some(b64_encode(&png)),
            blake3_hex: digest,
            os_handoff_required: false,
            page_count: None,
        };
        let decoded = decode_daemon_media_preview_png(&valid_resp)
            .unwrap_or_else(|e| panic!("decode valid daemon PNG: {e}"));
        assert_eq!((decoded.width, decoded.height), (4, 4));
        let mut cache = RasterLruCache::new();
        assert!(cache.insert("media::logo.svg".to_owned(), decoded));

        // Bad base64 rejected.
        assert!(decode_base64_std("abc").is_err());
        assert!(decode_base64_std("****").is_err());
        assert!(decode_base64_std("").is_err());

        // Length mismatch rejected.
        let mut bad_len = valid_resp.clone();
        bad_len.png_bytes += 1;
        assert!(decode_daemon_media_preview_png(&bad_len).is_err());

        // Digest mismatch rejected.
        let mut bad_digest = valid_resp.clone();
        bad_digest.blake3_hex = "ff".repeat(32);
        assert!(decode_daemon_media_preview_png(&bad_digest).is_err());

        // OS handoff rejected.
        let mut handoff = valid_resp.clone();
        handoff.os_handoff_required = true;
        assert!(decode_daemon_media_preview_png(&handoff).is_err());

        // Non-canonical base64 padding rejected; canonical accepted.
        assert!(decode_base64_std("AB==").is_err());
        assert!(decode_base64_std("AAB=").is_err());
        assert_eq!(decode_base64_std("AA==").ok(), Some(vec![0u8]));
        assert_eq!(decode_base64_std("AAA=").ok(), Some(vec![0u8, 0u8]));

        // Zero or oversized png_bytes rejected.
        let mut zero_len = valid_resp.clone();
        zero_len.png_bytes = 0;
        assert!(decode_daemon_media_preview_png(&zero_len).is_err());
        let mut huge_len = valid_resp.clone();
        huge_len.png_bytes = (MAX_RASTER_INPUT_BYTES as u32).saturating_add(1);
        assert!(decode_daemon_media_preview_png(&huge_len).is_err());

        // Uppercase blake3_hex rejected.
        let mut upper_hex = valid_resp.clone();
        upper_hex.blake3_hex = upper_hex.blake3_hex.to_ascii_uppercase();
        assert!(decode_daemon_media_preview_png(&upper_hex).is_err());

        // Valid JPEG disguised as PNG preview rejected by PNG magic check.
        let jpeg = encode_test_image(4, 4, image::ImageFormat::Jpeg);
        let jpeg_resp = srx_proto::MediaRenderPreviewResp {
            rel_path: "spoof.png".to_owned(),
            format: "png".to_owned(),
            width: 4,
            height: 4,
            png_bytes: jpeg.len() as u32,
            png_base64: Some(b64_encode(&jpeg)),
            blake3_hex: blake3::hash(&jpeg).to_hex().to_string(),
            os_handoff_required: false,
            page_count: None,
        };
        assert!(decode_daemon_media_preview_png(&jpeg_resp).is_err());

        // Spoofed width mismatch rejected.
        let mut bad_dim = valid_resp;
        bad_dim.width = 9;
        assert!(decode_daemon_media_preview_png(&bad_dim).is_err());
    }

    #[test]
    fn media_blocks_active_mimes_percent_reserved_and_invisibles_826() {
        for bad_mime in [
            "text/html",
            "TEXT/HTML",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/javascript",
            "application/javascript",
            "text/xml",
            "text/css",
        ] {
            assert_eq!(
                validate_mime_type(bad_mime),
                Err(MediaStreamError::InvalidMimeType),
                "expected rejected MIME: {bad_mime}"
            );
        }
        assert!(validate_mime_type("image/png").is_ok());

        for bad_path in [
            "assets/%2e%2e/secret.png",
            "assets/CON.png",
            "assets/nul",
            "assets/com1.jpg",
            "assets/lpt9.png",
            "assets/a\u{200B}b.png",
            "assets/a\u{E0041}b.png",
            "assets/trailing.",
            "assets/trailing ",
        ] {
            assert!(
                validate_safe_rel_path(bad_path).is_err(),
                "expected rejected path: {bad_path:?}"
            );
        }
        assert!(validate_safe_rel_path("assets/photo.png").is_ok());
    }

    #[test]
    fn adr0034_media_path_guard_rejects_fillers_and_tag_chars() {
        for bad in [
            "assets/\u{3164}a.png",
            "assets/\u{FFA0}a.png",
            "assets/\u{E0001}a.png",
        ] {
            assert!(
                validate_safe_rel_path(bad).is_err(),
                "expected rejected media path: {bad:?}"
            );
        }
        assert!(validate_safe_rel_path("assets/a.png").is_ok());
    }

    #[test]
    fn decode_viewport_png_rgba_valid_1x1_png_decodes() {
        let png = encode_test_image(1, 1, image::ImageFormat::Png);
        let decoded = decode_viewport_png_rgba(&png).unwrap_or_else(|| panic!("expected decoded"));
        assert_eq!(decoded.width, 1);
        assert_eq!(decoded.height, 1);
        assert_eq!(decoded.byte_len, 4);
        assert_eq!(decoded.rgba8.len(), 4);
        assert_eq!(decoded.source_blake3, *blake3::hash(&png).as_bytes());
    }

    #[test]
    fn decode_viewport_png_rgba_rejects_empty_bad_magic_truncated_and_oversized() {
        assert!(decode_viewport_png_rgba(&[]).is_none());

        let jpeg = encode_test_image(2, 2, image::ImageFormat::Jpeg);
        assert!(decode_viewport_png_rgba(&jpeg).is_none());
        assert!(decode_viewport_png_rgba(b"NOTAPNG!\x00\x00\x00\x00").is_none());

        let valid_png = encode_test_image(4, 4, image::ImageFormat::Png);
        assert!(decode_viewport_png_rgba(&valid_png[..valid_png.len() / 2]).is_none());
        assert!(decode_viewport_png_rgba(PNG_SIGNATURE).is_none());

        let mut oversized = Vec::with_capacity(MAX_VIEWPORT_PNG_BYTES + 1);
        oversized.extend_from_slice(PNG_SIGNATURE);
        oversized.resize(MAX_VIEWPORT_PNG_BYTES + 1, 0);
        assert!(decode_viewport_png_rgba(&oversized).is_none());
    }
}
