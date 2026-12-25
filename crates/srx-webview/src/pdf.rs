//! Pure-Rust visual PDF preview renderer moved out of `srx-ui` (`FF-095`, zero `mupdf`).

use crate::types::WebviewError;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, SecretMatcher};

/// Hard cap on PDF payload bytes accepted by `srx-webview` (`32 MiB`).
pub const MAX_PDF_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on PDF page count rendered or advertised.
pub const MAX_PDF_PAGES: usize = 2_000;
/// Maximum visual surface width or height in pixels.
pub const MAX_PDF_RENDER_DIM: u32 = 1024;
/// Maximum UTF-8 bytes returned in `text_excerpt`.
pub const MAX_PDF_EXCERPT_BYTES: usize = 512;

/// Forbidden active PDF directives rejected fail-closed.
const FORBIDDEN_PDF_ACTIONS: &[&str] = &[
    "/JavaScript",
    "/JS",
    "/Launch",
    "/OpenAction",
    "/EmbeddedFile",
    "/AA",
    "/RichMedia",
    "/XFA",
    "/GoToR",
    "/GoToE",
    "/AcroForm",
    "/Sound",
    "/Movie",
    "/Rendition",
    "/ResetForm",
    "/Named",
    "/SubmitForm",
    "/ImportData",
];

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_pdf_name_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'/' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'%'
        )
}

fn find_forbidden_pdf_action(bytes: &[u8]) -> Option<&'static str> {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'/' {
            i += 1;
            continue;
        }
        let mut token = String::with_capacity(24);
        token.push('/');
        let mut j = i + 1;
        let mut overflowed = false;
        while j < bytes.len() && !is_pdf_name_delimiter(bytes[j]) {
            let decoded = if bytes[j] == b'#'
                && j + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[j + 1]), hex_nibble(bytes[j + 2]))
            {
                j += 3;
                (hi << 4) | lo
            } else {
                let b = bytes[j];
                j += 1;
                b
            };
            if token.len() < 64 {
                token.push(char::from(decoded));
            } else {
                overflowed = true;
            }
        }
        if !overflowed
            && let Some(&matched) = FORBIDDEN_PDF_ACTIONS.iter().find(|&&f| f == token.as_str())
        {
            return Some(matched);
        }
        i = j;
    }
    None
}

/// Bounded RGBA8 visual representation of one rendered PDF page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfPageVisual {
    pub page_index: usize,
    pub width: u32,
    pub height: u32,
    pub rgba_pixels: Vec<u8>,
    pub text_excerpt: String,
}

/// Metadata and rendered visual page output from [`render_pdf_visual_preview`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfPreviewOutput {
    pub pdf_version: String,
    pub page_count: usize,
    pub title: String,
    pub rendered_page: PdfPageVisual,
}

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let is_osc = chars.peek() == Some(&']');
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if is_osc && c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn scrub_bounded(raw: &str, max_bytes: usize) -> String {
    let no_ansi = strip_ansi_sequences(raw);
    let cleaned: String = no_ansi
        .chars()
        .filter(|c| (!c.is_control() || *c == ' ') && !crate::is_invisible_format(*c))
        .collect();
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

fn find_unescaped_close_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i = i.saturating_add(2);
                continue;
            }
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_pdf_title(text: &str) -> String {
    if let Some(pos) = text.find("/Title") {
        let rest = text[pos + 6..].trim_start();
        if let Some(inner) = rest.strip_prefix('(')
            && let Some(end) = find_unescaped_close_paren(inner)
        {
            let title = scrub_bounded(&inner[..end], 128);
            if !title.is_empty() {
                return title;
            }
        }
    }
    "Untitled PDF".to_owned()
}

fn count_pdf_pages(text: &str) -> usize {
    let mut count = 0usize;
    let mut cursor = text;
    while let Some(pos) = cursor.find("/Type") {
        let rest = cursor[pos + 5..].trim_start();
        if let Some(after) = rest.strip_prefix("/Page")
            && after
                .as_bytes()
                .first()
                .is_none_or(|&b| is_pdf_name_delimiter(b))
        {
            count = count.saturating_add(1);
        }
        cursor = &cursor[pos + 5..];
    }
    count.max(1)
}

fn extract_text_excerpt(text: &str) -> String {
    let max_raw = MAX_PDF_EXCERPT_BYTES.saturating_mul(2);
    let mut out = String::new();
    let mut cursor = text;
    while let Some(open) = cursor.find('(') {
        let inner = &cursor[open + 1..];
        let Some(close) = find_unescaped_close_paren(inner) else {
            break;
        };
        let chunk = &inner[..close];
        if !chunk.is_empty() && chunk.is_ascii() {
            let remaining = max_raw.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            let take = chunk.len().min(max_raw.saturating_sub(out.len()));
            out.push_str(&chunk[..take]);
            if out.len() >= max_raw {
                break;
            }
        }
        cursor = &inner[close + 1..];
    }
    scrub_bounded(&out, MAX_PDF_EXCERPT_BYTES)
}

fn paint_page_canvas(
    width: u32,
    height: u32,
    page_index: usize,
    content_hash: &[u8; 32],
) -> Vec<u8> {
    let total = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    let mut pixels = vec![0xF4u8; total];
    let w = width as usize;
    let h = height as usize;
    let accent = [
        content_hash[page_index % 32].max(32),
        content_hash[(page_index + 7) % 32].max(48),
        content_hash[(page_index + 13) % 32].max(64),
        0xFFu8,
    ];
    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            let border = x == 0 || y == 0 || x + 1 == w || y + 1 == h;
            let header = y < (h / 8).max(4) && x > 2 && x + 2 < w;
            let text_rule = y % 8 == 4 && y > h / 6 && y + 6 < h && x > 4 && x + 8 < w;
            let px = if border {
                [0x33, 0x3A, 0x45, 0xFF]
            } else if header {
                accent
            } else if text_rule {
                [0x24, 0x29, 0x2E, 0xFF]
            } else {
                [0xFA, 0xFA, 0xFC, 0xFF]
            };
            pixels[idx..idx + 4].copy_from_slice(&px);
        }
    }
    pixels
}

/// Validates and renders a deterministic visual preview of a PDF page inside `srx-webview`.
pub fn render_pdf_visual_preview(
    pdf_bytes: &[u8],
    page_index: usize,
    width: u32,
    height: u32,
) -> Result<PdfPreviewOutput, WebviewError> {
    if pdf_bytes.is_empty() || pdf_bytes.len() > MAX_PDF_BYTES {
        return Err(WebviewError::PdfRejected(format!(
            "PDF byte length must be 1..={MAX_PDF_BYTES}"
        )));
    }
    if width == 0 || height == 0 || width > MAX_PDF_RENDER_DIM || height > MAX_PDF_RENDER_DIM {
        return Err(WebviewError::PdfRejected(format!(
            "render dimensions must be 1..={MAX_PDF_RENDER_DIM}"
        )));
    }
    if pdf_bytes.len() < 8 || !pdf_bytes.starts_with(b"%PDF-") {
        return Err(WebviewError::PdfRejected("missing %PDF- header".to_owned()));
    }
    let ver_bytes = &pdf_bytes[5..8];
    let version = std::str::from_utf8(ver_bytes)
        .map_err(|_| WebviewError::PdfRejected("invalid PDF version bytes".to_owned()))?
        .to_owned();
    if (!version.starts_with("1.") && !version.starts_with("2.")) || !ver_bytes[2].is_ascii_digit()
    {
        return Err(WebviewError::PdfRejected(format!(
            "unsupported PDF version: {version}"
        )));
    }
    if let Some(rest_after_ver) = pdf_bytes.get(8)
        && !matches!(rest_after_ver, b'\r' | b'\n' | b' ' | b'\t')
    {
        return Err(WebviewError::PdfRejected(
            "malformed PDF version header".to_owned(),
        ));
    }
    if let Some(forbidden) = find_forbidden_pdf_action(pdf_bytes) {
        return Err(WebviewError::PdfRejected(format!(
            "active directive {forbidden} is forbidden"
        )));
    }
    let lossy = String::from_utf8_lossy(pdf_bytes);
    let page_count = count_pdf_pages(&lossy);
    if page_count > MAX_PDF_PAGES {
        return Err(WebviewError::PdfRejected(format!(
            "page count {page_count} exceeds cap {MAX_PDF_PAGES}"
        )));
    }
    if page_index >= page_count {
        return Err(WebviewError::PdfRejected(format!(
            "page index {page_index} out of range for {page_count} page(s)"
        )));
    }
    let title = extract_pdf_title(&lossy);
    let text_excerpt = extract_text_excerpt(&lossy);
    let digest = blake3::hash(pdf_bytes);
    let rgba_pixels = paint_page_canvas(width, height, page_index, digest.as_bytes());
    Ok(PdfPreviewOutput {
        pdf_version: version,
        page_count,
        title,
        rendered_page: PdfPageVisual {
            page_index,
            width,
            height,
            rgba_pixels,
            text_excerpt,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_preview_strips_ansi_split_secrets_and_ignores_page_mode_tokens()
    -> Result<(), WebviewError> {
        let pdf = "%PDF-1.7\n1 0 obj << /Type /Catalog /Type /PageMode /Type /Page /Title (\x1b[31m\u{200B}) >> (ghp_\x1b[31m1234567890abcdefghijklmnop) endobj";
        let out = render_pdf_visual_preview(pdf.as_bytes(), 0, 32, 32)?;
        assert_eq!(out.page_count, 1);
        assert_eq!(out.title, "Untitled PDF");
        assert!(!out.rendered_page.text_excerpt.contains("ghp_"));
        assert!(!out.rendered_page.text_excerpt.contains("[31m"));

        let raw_bad = b"%PDF-1.7\n\xff/Java#53cript (alert)\n";
        assert!(render_pdf_visual_preview(raw_bad, 0, 32, 32).is_err());
        Ok(())
    }
}
