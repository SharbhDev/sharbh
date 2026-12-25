//! Desktop security guards: deep links, drop/paste, OSC 8 links, preview URLs, and safe previews.

use crate::workspace::{is_bidi_override, is_sensitive_search_path};
use srx_kit::{SurfaceError, sanitize_mermaid_block};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};

/// Maximum accepted `sharbh://v1/` deep link length (`INV-GUI-01`).
pub const MAX_DEEP_LINK_BYTES: usize = 2048;
/// Maximum accepted dropped or pasted file path length.
pub const MAX_DROPPED_PATH_BYTES: usize = 1_024;
/// Minimum dwell interval between accepted deep links in milliseconds (`INV-GUI-01`).
pub const DEEP_LINK_MIN_DWELL_MS: u64 = 500;
/// Maximum dropped or pasted image byte size (`10 MiB`, `VER-SURF-59`).
pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Maximum dropped or pasted image width or height in pixels (`VER-SURF-59`).
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Maximum Markdown preview byte size before auto-switching to raw text (`600 KiB`).
pub const MAX_MARKDOWN_PREVIEW_BYTES: usize = 600 * 1024;

/// Closed allowlist of `sharbh://v1/` deep-link verbs (`INV-GUI-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepLinkAction {
    OpenWorkspace { query: String },
    OpenSession { query: String },
    ReviewDiff { query: String },
    ShowPlan { query: String },
}

/// Validates `sharbh://v1/` deep links with length cap, verb allowlist, and dwell rate limit.
#[derive(Debug, Default)]
pub struct DeepLinkGuard {
    last_accepted_ms: Option<u64>,
}

impl DeepLinkGuard {
    /// Creates a fresh deep-link guard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses and validates a deep link at `now_ms`.
    pub fn validate(&mut self, raw: &str, now_ms: u64) -> Result<DeepLinkAction, SurfaceError> {
        if raw.len() > MAX_DEEP_LINK_BYTES {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link exceeds 2048 B cap".to_owned(),
            });
        }
        if raw
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c) || is_forbidden_invisible(c))
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link contains control, BiDi, or invisible characters".to_owned(),
            });
        }
        if let Some(prev) = self.last_accepted_ms
            && now_ms.saturating_sub(prev) < DEEP_LINK_MIN_DWELL_MS
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link dwell interval below 500 ms".to_owned(),
            });
        }
        let Some(rest) = raw.strip_prefix("sharbh://v1/") else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        };
        let (verb, query) = match rest.split_once('?') {
            Some((v, q)) => (v, q.to_owned()),
            None => (rest, String::new()),
        };
        let action = match verb {
            "open-workspace" => DeepLinkAction::OpenWorkspace { query },
            "open-session" => DeepLinkAction::OpenSession { query },
            "review-diff" => DeepLinkAction::ReviewDiff { query },
            "show-plan" => DeepLinkAction::ShowPlan { query },
            _ => {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
        };
        self.last_accepted_ms = Some(now_ms);
        Ok(action)
    }
}

/// Sanitized drop or paste payload returned by [`DropPasteGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropPastePayload {
    Text(String),
    Path(String),
    Image {
        bytes: Vec<u8>,
        format: &'static str,
    },
}

/// Enforces dotfile blocking, HTML/EXIF stripping, paste terminator blocking, and secret scanning.
#[derive(Debug, Default)]
pub struct DropPasteGuard;

impl DropPasteGuard {
    /// Creates a new drop/paste guard.
    pub const fn new() -> Self {
        Self
    }

    /// Validates and sanitizes dropped or pasted UTF-8 text (`INV-GUI-02`).
    pub fn sanitize_text(&self, input: &str) -> Result<DropPastePayload, SurfaceError> {
        if input.contains("\x1b[201~")
            || input.contains("\x1b[200~")
            || input.contains("\u{009B}201~")
            || input.contains("\u{009B}200~")
        {
            return Err(SurfaceError::Platform(
                "bracketed paste terminator rejected".to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(input.as_bytes()) {
            return Err(SurfaceError::SecretBlocked);
        }
        Ok(DropPastePayload::Text(strip_html_tags(input)))
    }

    /// Validates a dropped file path and blocks sensitive dotfiles (`.env`, `.ssh`, `.git`) and traversal.
    pub fn validate_path(&self, path: &str) -> Result<DropPastePayload, SurfaceError> {
        if path.is_empty()
            || path.len() > MAX_DROPPED_PATH_BYTES
            || path
                .chars()
                .any(|c| c.is_control() || is_bidi_override(c) || is_forbidden_invisible(c))
        {
            return Err(SurfaceError::Platform(
                "dropped path empty, oversized, or contains control/BiDi characters".to_owned(),
            ));
        }
        for name in path.split(['/', '\\']) {
            if name == ".." || (name.starts_with('.') && name != ".") {
                return Err(SurfaceError::Platform(format!(
                    "dotfile or traversal drop blocked: {name}"
                )));
            }
        }
        if is_sensitive_search_path(path) {
            return Err(SurfaceError::Platform(format!(
                "sensitive path drop blocked: {path}"
            )));
        }
        Ok(DropPastePayload::Path(path.to_owned()))
    }

    /// Validates image dimensions (`<= 4096^2`), size (`<= 10 MiB`), and strips JPEG EXIF APP1.
    pub fn sanitize_image(
        &self,
        bytes: &[u8],
        width: u32,
        height: u32,
    ) -> Result<DropPastePayload, SurfaceError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(SurfaceError::Platform(format!(
                "image exceeds 10 MiB cap: {} B",
                bytes.len()
            )));
        }
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(SurfaceError::Platform(format!(
                "image dimensions out of cap: {width}x{height}"
            )));
        }
        if bytes.starts_with(&[0xFF, 0xD8]) {
            return Ok(DropPastePayload::Image {
                bytes: strip_jpeg_exif(bytes),
                format: "jpeg",
            });
        }
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
                return Err(SurfaceError::Platform(
                    "truncated PNG IHDR header".to_owned(),
                ));
            }
            let ihdr_w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let ihdr_h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if ihdr_w == 0 || ihdr_h == 0 || ihdr_w > MAX_IMAGE_DIM || ihdr_h > MAX_IMAGE_DIM {
                return Err(SurfaceError::Platform(format!(
                    "PNG IHDR dimensions out of cap: {ihdr_w}x{ihdr_h}"
                )));
            }
            return Ok(DropPastePayload::Image {
                bytes: bytes.to_vec(),
                format: "png",
            });
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            return Ok(DropPastePayload::Image {
                bytes: bytes.to_vec(),
                format: "webp",
            });
        }
        Err(SurfaceError::Platform(
            "unsupported image signature".to_owned(),
        ))
    }
}

/// Classification of an approved OSC 8 hyperlink (`INV-SURF-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Osc8LinkKind {
    Https,
    Http,
    WorktreeFile,
    DeepLink,
}

/// Validated OSC 8 link result with Punycode and Bidi warning flag (`VER-SURF-58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc8LinkResult {
    pub kind: Osc8LinkKind,
    pub url: String,
    pub homograph_warning: bool,
}

/// Validates OSC 8 hyperlinks, blocking UNC/`smb://` and flagging Punycode/Bidi characters.
#[derive(Debug, Clone)]
pub struct Osc8LinkGuard {
    worktree_root: String,
}

impl Osc8LinkGuard {
    /// Creates a guard scoped to `worktree_root` for `file://` URLs.
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            worktree_root: worktree_root.into(),
        }
    }

    /// Validates an OSC 8 target URL (`INV-SURF-24`, `VER-SURF-58`).
    pub fn validate(&self, raw: &str) -> Result<Osc8LinkResult, SurfaceError> {
        if raw.len() > 4096
            || raw.chars().any(|c| {
                c.is_control() || c.is_whitespace() || matches!(c, '\u{E0000}'..='\u{E007F}')
            })
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        }
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("smb://")
            || lower.starts_with("file://\\\\")
            || lower.starts_with("file:////")
            || lower.starts_with("javascript:")
            || lower.starts_with("data:")
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        }
        let kind = if let Some(rest) = lower.strip_prefix("https://") {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
            if auth.is_empty() || auth.contains('@') {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::Https
        } else if let Some(rest) = lower.strip_prefix("http://") {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
            if auth.is_empty() || auth.contains('@') {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::Http
        } else if let Some(rest) = lower.strip_prefix("sharbh://v1/") {
            if rest.is_empty() || rest.starts_with('/') {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::DeepLink
        } else if let Some(path_part) = raw.strip_prefix("file://") {
            let path_lower = path_part.to_ascii_lowercase();
            if path_part.contains("..")
                || path_part.contains('\\')
                || path_lower.contains("%2e")
                || path_lower.contains("%2f")
                || path_lower.contains("%5c")
                || path_lower.contains("%00")
                || path_lower.contains("%0d")
                || path_lower.contains("%0a")
            {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            let root_trimmed = self.worktree_root.trim_end_matches('/');
            if root_trimmed.is_empty()
                || !(path_part == root_trimmed
                    || path_part
                        .strip_prefix(root_trimmed)
                        .is_some_and(|rest| rest.starts_with('/')))
            {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::WorktreeFile
        } else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        };

        let homograph_warning = lower.contains("xn--") || contains_bidi_control(raw);
        Ok(Osc8LinkResult {
            kind,
            url: raw.to_owned(),
            homograph_warning,
        })
    }
}

/// Validates worktree-isolated preview origins (`<branch>-<hash>.localhost`, `INV-GUI-07`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PreviewUrlGuard;

impl PreviewUrlGuard {
    /// Creates a new preview URL guard.
    pub const fn new() -> Self {
        Self
    }

    /// Accepts only `<branch>-<hash>.localhost` origins and blocks raw loopback/metadata hosts.
    pub fn validate(&self, url: &str) -> Result<String, SurfaceError> {
        if url.len() > 4096
            || url.contains('\\')
            || url.chars().any(|c| {
                c.is_control()
                    || is_bidi_override(c)
                    || is_forbidden_invisible(c)
                    || c.is_whitespace()
            })
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let lower = url.to_ascii_lowercase();
        let after_scheme = if let Some(rest) = lower.strip_prefix("https://") {
            rest
        } else if let Some(rest) = lower.strip_prefix("http://") {
            rest
        } else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        };
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let host = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
                {
                    return Err(SurfaceError::PreviewHostBlocked {
                        url: url.to_owned(),
                    });
                }
                h
            }
            None => authority,
        };
        if host.is_empty()
            || host == "127.0.0.1"
            || host == "0.0.0.0"
            || host == "localhost"
            || host == "169.254.169.254"
            || host.starts_with('[')
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let Some(sub) = host.strip_suffix(".localhost") else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        };
        let valid_label = !sub.is_empty()
            && sub.len() <= 63
            && !sub.starts_with('-')
            && !sub.ends_with('-')
            && sub.contains('-')
            && sub
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_label {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let path_and_query = after_scheme.get(authority.len()..).unwrap_or("");
        let path_only = path_and_query.split(['?', '#']).next().unwrap_or("");
        if path_only.split('/').any(|seg| seg == "..")
            || ["%2e", "%2f", "%5c", "%00", "%0d", "%0a"]
                .iter()
                .any(|needle| path_and_query.contains(needle))
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        Ok(url.to_owned())
    }
}

/// Output produced by [`PreviewRenderer`] without `mupdf` or WebView runtimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewRenderOutput {
    Markdown {
        safe_text: String,
        mermaid_blocks: Vec<String>,
    },
    RawFallback {
        reason: String,
        bytes_len: usize,
    },
    ImageMeta {
        width: u32,
        height: u32,
        format: &'static str,
    },
    PdfHeader {
        version: String,
        bytes_len: usize,
    },
}

/// Safe pure-Rust preview renderer for Markdown, Mermaid, image headers, and PDF headers.
#[derive(Debug, Default, Clone, Copy)]
pub struct PreviewRenderer;

impl PreviewRenderer {
    /// Creates a new preview renderer.
    pub const fn new() -> Self {
        Self
    }

    /// Renders Markdown safely, switching to raw fallback above `600 KiB`.
    pub fn render_markdown(&self, markdown: &str) -> Result<PreviewRenderOutput, SurfaceError> {
        if markdown.len() > MAX_MARKDOWN_PREVIEW_BYTES {
            return Ok(PreviewRenderOutput::RawFallback {
                reason: "markdown exceeds 600 KiB preview cap".to_owned(),
                bytes_len: markdown.len(),
            });
        }
        let mut mermaid_blocks = Vec::new();
        let mut in_mermaid = false;
        let mut current = String::new();
        let mut text_out = String::new();

        for line in markdown.lines() {
            let trimmed = line.trim();
            if !in_mermaid && trimmed.to_ascii_lowercase().starts_with("```mermaid") {
                in_mermaid = true;
                current.clear();
                continue;
            }
            if in_mermaid && trimmed == "```" {
                in_mermaid = false;
                let cleaned = sanitize_mermaid_block(&current)?;
                mermaid_blocks.push(cleaned);
                continue;
            }
            if in_mermaid {
                current.push_str(line);
                current.push('\n');
            } else {
                text_out.push_str(&strip_html_tags(line));
                text_out.push('\n');
            }
        }
        if in_mermaid {
            let cleaned = sanitize_mermaid_block(&current)?;
            mermaid_blocks.push(cleaned);
        }
        Ok(PreviewRenderOutput::Markdown {
            safe_text: text_out,
            mermaid_blocks,
        })
    }

    /// Parses basic PNG header dimensions without decoding compressed pixel data.
    pub fn inspect_image_header(&self, bytes: &[u8]) -> Result<PreviewRenderOutput, SurfaceError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(SurfaceError::Platform(format!(
                "image exceeds 10 MiB cap: {} B",
                bytes.len()
            )));
        }
        if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            if &bytes[12..16] != b"IHDR" {
                return Err(SurfaceError::Platform("invalid PNG IHDR chunk".to_owned()));
            }
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
                return Err(SurfaceError::Platform(format!(
                    "PNG dimensions out of cap: {width}x{height}"
                )));
            }
            return Ok(PreviewRenderOutput::ImageMeta {
                width,
                height,
                format: "png",
            });
        }
        if bytes.starts_with(&[0xFF, 0xD8]) {
            return Ok(PreviewRenderOutput::ImageMeta {
                width: 0,
                height: 0,
                format: "jpeg",
            });
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            return Ok(PreviewRenderOutput::ImageMeta {
                width: 0,
                height: 0,
                format: "webp",
            });
        }
        Err(SurfaceError::Platform(
            "unrecognized image header".to_owned(),
        ))
    }

    /// Parses a `%PDF-1.x` or `%PDF-2.x` header in pure Rust without `mupdf`.
    pub fn inspect_pdf_header(&self, bytes: &[u8]) -> Result<PreviewRenderOutput, SurfaceError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(SurfaceError::Platform(format!(
                "PDF exceeds 10 MiB header cap: {} B",
                bytes.len()
            )));
        }
        if bytes.len() < 8 || !bytes.starts_with(b"%PDF-") {
            return Err(SurfaceError::Platform("invalid PDF header".to_owned()));
        }
        let ver_bytes = &bytes[5..8];
        let version = std::str::from_utf8(ver_bytes)
            .map_err(|_| SurfaceError::Platform("non-UTF8 PDF version".to_owned()))?
            .to_owned();
        if (!version.starts_with("1.") && !version.starts_with("2."))
            || !ver_bytes[2].is_ascii_digit()
        {
            return Err(SurfaceError::Platform(format!(
                "unsupported PDF version: {version}"
            )));
        }
        Ok(PreviewRenderOutput::PdfHeader {
            version,
            bytes_len: bytes.len(),
        })
    }
}

const fn is_forbidden_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200D}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn strip_jpeg_exif(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8]) {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[0..2]);
    let mut i = 2;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let marker = bytes[i + 1];
        // Start of Scan (0xDA) or End of Image (0xD9): copy remainder unchanged.
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if i + 3 >= bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        let next = i.saturating_add(2).saturating_add(seg_len);
        if next > bytes.len() || seg_len < 2 {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        // Drop APP1 (0xFFE1) which holds EXIF/XMP metadata.
        if marker != 0xE1 {
            out.extend_from_slice(&bytes[i..next]);
        }
        i = next;
    }
    out
}

#[cfg(test)]
mod security_hardening_tests {
    use super::*;

    #[test]
    fn guards_block_unicode_tags_userinfo_spoofing_and_preview_traversal() {
        let mut dl = DeepLinkGuard::new();
        assert!(
            dl.validate("sharbh://v1/open-workspace?a=\u{E0041}", 1000)
                .is_err()
        );
        assert!(
            dl.validate("sharbh://v1/open-workspace?a=\u{200B}", 1000)
                .is_err()
        );

        let dp = DropPasteGuard::new();
        assert!(dp.validate_path("src/\u{E0041}main.rs").is_err());

        let osc = Osc8LinkGuard::new("/work/repo");
        assert!(osc.validate("https://trusted.com@evil.com/path").is_err());
        assert!(osc.validate("https://example.com/\u{E0041}").is_err());
        assert!(osc.validate("https://example.com/\u{009B}31m").is_err());
        assert!(osc.validate("file:///work/repo/a%0d%0ab").is_err());

        let preview = PreviewUrlGuard::new();
        assert!(
            preview
                .validate("https://feat-1a2b.localhost/../../admin")
                .is_err()
        );
        assert!(
            preview
                .validate("https://feat-1a2b.localhost/%2e%2e/secret")
                .is_err()
        );
        assert!(
            preview
                .validate("https://feat-1a2b.localhost/\u{E0041}")
                .is_err()
        );
        assert!(preview.validate("https://feat-1a2b.localhost/app").is_ok());
    }
}
