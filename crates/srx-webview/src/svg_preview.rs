//! Bounded untrusted SVG preview rasterizer for `srx-webview` (`--mode media`).
//!
//! Uses `resvg` with `system-fonts` disabled and a bundled clean-room in-memory `srx-font`
//! TTF fallback so untrusted SVGs never trigger network requests, local file reads,
//! DTD/entity expansion, scripts, foreignObjects, or system font enumeration.

use crate::image_preview::RasterPreviewOutput;
use crate::types::WebviewError;
use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{ImageHrefResolver, Options, Tree, fontdb};
use std::sync::{Arc, OnceLock};

/// Hard maximum untrusted SVG input size (`1 MiB`).
pub const MAX_SVG_INPUT_BYTES: usize = 1024 * 1024;
/// Hard maximum rendered SVG width or height in pixels (`2048 px`).
pub const MAX_SVG_RENDER_DIM: u32 = 2048;
/// Hard maximum decoded RGBA8 buffer size (`16 MiB`, matching `MAX_RASTER_RGBA_BYTES`).
pub const MAX_SVG_RGBA_BYTES: usize = 16 * 1024 * 1024;

const BUNDLED_FONT_FAMILY: &str = "Sharbh Sans";

static BUNDLED_FONTDB: OnceLock<Arc<fontdb::Database>> = OnceLock::new();

fn bundled_fontdb() -> Arc<fontdb::Database> {
    Arc::clone(BUNDLED_FONTDB.get_or_init(|| {
        let mut db = fontdb::Database::new();
        let mut glyphs = vec![srx_font::latin::build_notdef(srx_font::FontWeight::Regular)];
        glyphs.extend(srx_font::latin::build_latin_and_symbols(
            srx_font::FontWeight::Regular,
            srx_font::FontStyle::Upright,
            srx_font::GlyphMetricMode::Proportional,
        ));
        let meta = srx_font::FontMetadata {
            family: BUNDLED_FONT_FAMILY.to_owned(),
            subfamily: "Regular".to_owned(),
            full_name: "Sharbh Sans Regular".to_owned(),
            postscript_name: "SharbhSans-Regular".to_owned(),
            unique_id: "SharbhSans-Regular".to_owned(),
            version_str: "Version 0.001".to_owned(),
            weight_class: 400,
            is_italic: false,
            is_fixed_pitch: false,
            panose_proportion: 3,
            copyright: "Sharbh".to_owned(),
            manufacturer: "Sharbh".to_owned(),
            designer: "Sharbh".to_owned(),
            description: "Bundled SVG fallback font".to_owned(),
            vendor_url: "https://sharbh.dev".to_owned(),
            license_desc: "Apache-2.0".to_owned(),
            license_url: "https://www.apache.org/licenses/LICENSE-2.0".to_owned(),
        };
        if let Ok(ttf_bytes) = srx_font::build_ttf(&meta, &glyphs, &[], &[]) {
            db.load_font_data(ttf_bytes);
            db.set_sans_serif_family(BUNDLED_FONT_FAMILY);
            db.set_serif_family(BUNDLED_FONT_FAMILY);
            db.set_monospace_family(BUNDLED_FONT_FAMILY);
        }
        Arc::new(db)
    }))
}

fn contains_inline_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        if bytes[i].is_ascii_whitespace() && bytes[i + 1] == b'o' && bytes[i + 2] == b'n' {
            let mut j = i + 3;
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j > start {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn validate_untrusted_svg(svg_bytes: &[u8]) -> Result<(), WebviewError> {
    if svg_bytes.is_empty() || svg_bytes.len() > MAX_SVG_INPUT_BYTES {
        return Err(WebviewError::ImageRejected(format!(
            "SVG byte length must be 1..={MAX_SVG_INPUT_BYTES}"
        )));
    }
    if svg_bytes.contains(&0) {
        return Err(WebviewError::ImageRejected(
            "SVG payload contains embedded NUL byte".to_owned(),
        ));
    }
    let text = std::str::from_utf8(svg_bytes)
        .map_err(|_| WebviewError::ImageRejected("SVG payload must be valid UTF-8".to_owned()))?;
    let lower = text.to_ascii_lowercase();
    if !lower.contains("<svg") {
        return Err(WebviewError::ImageRejected(
            "SVG payload missing <svg root element".to_owned(),
        ));
    }
    const FORBIDDEN_SUBSTRINGS: &[(&str, &str)] = &[
        ("<!entity", "XML entity declarations are forbidden"),
        ("<!doctype", "XML DOCTYPE declarations are forbidden"),
        ("<script", "SVG script elements are forbidden"),
        ("</script", "SVG script elements are forbidden"),
        ("<foreignobject", "SVG foreignObject elements are forbidden"),
        ("javascript:", "javascript: URIs are forbidden in SVG"),
        ("vbscript:", "vbscript: URIs are forbidden in SVG"),
        (
            "http://",
            "external http:// references are forbidden in SVG",
        ),
        (
            "https://",
            "external https:// references are forbidden in SVG",
        ),
        ("file://", "local file:// references are forbidden in SVG"),
        ("ftp://", "external ftp:// references are forbidden in SVG"),
        ("data:image/svg", "nested SVG data URIs are forbidden"),
        ("xlink:href=\"http", "external xlink:href is forbidden"),
        ("href=\"http", "external href is forbidden"),
        ("href=\"file", "local file href is forbidden"),
        ("url(http", "external CSS url() is forbidden"),
        ("url(file", "local file CSS url() is forbidden"),
    ];
    for &(needle, reason) in FORBIDDEN_SUBSTRINGS {
        if lower.contains(needle) {
            return Err(WebviewError::ImageRejected(reason.to_owned()));
        }
    }
    if contains_inline_event_handler(&lower) {
        return Err(WebviewError::ImageRejected(
            "inline SVG event handler attributes are forbidden".to_owned(),
        ));
    }
    Ok(())
}

/// Validates and rasterizes an untrusted SVG into a bounded RGBA8 pixel buffer.
pub fn render_svg_preview(
    svg_bytes: &[u8],
    max_width: u32,
    max_height: u32,
) -> Result<RasterPreviewOutput, WebviewError> {
    if max_width == 0
        || max_height == 0
        || max_width > MAX_SVG_RENDER_DIM
        || max_height > MAX_SVG_RENDER_DIM
    {
        return Err(WebviewError::ImageRejected(format!(
            "SVG target bounds {max_width}x{max_height} must be in 1..={MAX_SVG_RENDER_DIM}"
        )));
    }
    validate_untrusted_svg(svg_bytes)?;

    let options = Options {
        resources_dir: None,
        font_family: BUNDLED_FONT_FAMILY.to_owned(),
        fontdb: bundled_fontdb(),
        image_href_resolver: ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..Options::default()
    };

    let tree = Tree::from_data(svg_bytes, &options)
        .map_err(|e| WebviewError::ImageRejected(format!("SVG parse failed: {e}")))?;

    let svg_size = tree.size();
    let src_w = svg_size.width();
    let src_h = svg_size.height();
    if !src_w.is_finite() || !src_h.is_finite() || src_w <= 0.0 || src_h <= 0.0 {
        return Err(WebviewError::ImageRejected(
            "SVG intrinsic dimensions must be finite and positive".to_owned(),
        ));
    }

    let scale = (max_width as f32 / src_w)
        .min(max_height as f32 / src_h)
        .min(1.0);
    let width = ((src_w * scale).round() as u32).clamp(1, MAX_SVG_RENDER_DIM);
    let height = ((src_h * scale).round() as u32).clamp(1, MAX_SVG_RENDER_DIM);

    let rgba_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| WebviewError::ImageRejected("SVG RGBA byte size overflow".to_owned()))?;
    if rgba_len > MAX_SVG_RGBA_BYTES {
        return Err(WebviewError::ImageRejected(format!(
            "SVG RGBA size {rgba_len} exceeds cap {MAX_SVG_RGBA_BYTES}"
        )));
    }

    let mut pixmap = Pixmap::new(width, height).ok_or_else(|| {
        WebviewError::ImageRejected(format!("failed to allocate {width}x{height} SVG pixmap"))
    })?;
    let sx = width as f32 / src_w;
    let sy = height as f32 / src_h;
    let transform = Transform::from_scale(sx, sy);
    resvg::render(&tree, transform, &mut pixmap.as_mut());

    Ok(RasterPreviewOutput {
        format: "svg".to_owned(),
        width,
        height,
        rgba_pixels: pixmap.take(),
    })
}
