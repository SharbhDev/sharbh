//! Deterministic pure-Rust tagged `PDF 1.7` (`16:9` `960x540 pt`) generator with native vector SVG diagrams and `/Alt` tags.

use crate::deck::{LoadedPitch, format_epistemic_label};
use crate::error::PitchError;
use crate::svg_render::{SvgOp, parse_svg_ops};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::fmt::Write as _;
use std::io::Write;

const PAGE_W: f32 = 960.0;
const PAGE_H: f32 = 540.0;

// Hero diagram frame inside the 85% hero panel (exact 16:9 scale from 1280x720 SVG).
const HERO_X0: f32 = 138.0;
const HERO_Y0: f32 = 142.0;
const HERO_W: f32 = 528.0;
const HERO_H: f32 = 297.0;
const HERO_SCALE: f32 = 0.4125; // 528 / 1280 == 297 / 720
const BEZIER_K: f32 = 0.552_284_8;

pub fn build_pdf(loaded: &LoadedPitch) -> Result<Vec<u8>, PitchError> {
    let mut objs: Vec<Vec<u8>> = Vec::new();
    let add_obj = |objs: &mut Vec<Vec<u8>>, body: Vec<u8>| -> usize {
        objs.push(body);
        objs.len() // 1-indexed PDF object ID
    };

    // Reserve IDs 1..=7 for Catalog, Pages, F1..F4, StructTreeRoot.
    let catalog_id = add_obj(&mut objs, Vec::new());
    let pages_id = add_obj(&mut objs, Vec::new());
    let font_reg = add_obj(
        &mut objs,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let font_bold = add_obj(
        &mut objs,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let font_mono_bold = add_obj(
        &mut objs,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let font_mono = add_obj(
        &mut objs,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".to_vec(),
    );
    let struct_root_id = add_obj(&mut objs, Vec::new());

    let total = loaded.deck.slides.len();
    if total == 0 {
        return Err(PitchError::InvalidSpec(
            "cannot build PDF from empty slide deck".to_owned(),
        ));
    }
    let mut page_ids = Vec::with_capacity(total);
    let mut fig_ids = Vec::with_capacity(total);

    for (idx, slide) in loaded.deck.slides.iter().enumerate() {
        let num = idx + 1;
        let stream_text = render_page_stream(loaded, slide, num, total);
        let stream_bytes = zlib_compress(stream_text.as_bytes())?;
        let mut content_body = format!(
            "<< /Filter /FlateDecode /Length {} >>\nstream\n",
            stream_bytes.len()
        )
        .into_bytes();
        content_body.extend_from_slice(&stream_bytes);
        content_body.extend_from_slice(b"\nendstream");
        let content_id = add_obj(&mut objs, content_body);

        let page_obj = format!(
            "<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W:.0} {PAGE_H:.0}] /StructParents {idx} /Resources << /Font << /F1 {font_reg} 0 R /F2 {font_bold} 0 R /F3 {font_mono_bold} 0 R /F4 {font_mono} 0 R >> >> /Contents {content_id} 0 R >>"
        );
        let page_id = add_obj(&mut objs, page_obj.into_bytes());
        page_ids.push(page_id);

        let alt = pdf_escape(&slide.hero_alt);
        let fig_obj = format!(
            "<< /Type /StructElem /S /Figure /P {struct_root_id} 0 R /Pg {page_id} 0 R /K 0 /Alt ({alt}) >>"
        );
        fig_ids.push(add_obj(&mut objs, fig_obj.into_bytes()));
    }

    let kids = page_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    objs[pages_id - 1] = format!("<< /Type /Pages /Kids [{kids}] /Count {total} >>").into_bytes();

    let fig_kids = fig_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    objs[struct_root_id - 1] = format!("<< /Type /StructTreeRoot /K [{fig_kids}] >>").into_bytes();

    objs[catalog_id - 1] = format!(
        "<< /Type /Catalog /Pages {pages_id} 0 R /Lang (en-US) /MarkInfo << /Marked true >> /StructTreeRoot {struct_root_id} 0 R >>"
    )
    .into_bytes();

    let info_id = add_obj(
        &mut objs,
        b"<< /Title (Sharbh Trinity Informational Thesis Deck) /Author (Sarvex Jatasra) /Producer (srx-pitch) /CreationDate (D:20261223000000Z) /ModDate (D:20261223000000Z) >>".to_vec(),
    );

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::with_capacity(objs.len() + 1);
    offsets.push(0usize);
    for (idx, body) in objs.iter().enumerate() {
        offsets.push(out.len());
        let _ = writeln!(out, "{} 0 obj", idx + 1);
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len();
    let _ = writeln!(out, "xref\n0 {}", objs.len() + 1);
    out.extend_from_slice(b"0000000000 65535 f \n");
    for &off in offsets.iter().skip(1) {
        if off > 9_999_999_999 {
            return Err(PitchError::BudgetExceeded(
                "PDF object offset exceeds 10-digit xref limit".to_owned(),
            ));
        }
        let _ = writeln!(out, "{off:010} 00000 n ");
    }
    let _ = write!(
        out,
        "trailer\n<< /Size {} /Root {catalog_id} 0 R /Info {info_id} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        objs.len() + 1
    );
    Ok(out)
}

fn render_page_stream(
    loaded: &LoadedPitch,
    slide: &crate::deck::PitchSlide,
    num: usize,
    total: usize,
) -> String {
    let mut s = String::new();
    // Canvas background #0D1117
    let _ = writeln!(s, "0.051 0.067 0.090 rg 0 0 960 540 re f");
    // Hero zone #161D29
    let _ = writeln!(s, "0.086 0.114 0.161 rg 20 38 764 482 re f");
    let _ = writeln!(s, "0.200 0.255 0.333 RG 0.8 w 20 38 764 482 re S");
    // Provenance Rail #070A0F
    let _ = writeln!(s, "0.027 0.039 0.059 rg 796 38 144 482 re f");
    let _ = writeln!(s, "0.392 0.455 0.545 RG 0.8 w 796 38 144 482 re S");

    // Eyebrow
    draw_text(
        &mut s,
        "F2",
        8.5,
        36.0,
        498.0,
        "0.918 0.345 0.047",
        &format!(
            "SLIDE {num:02} / {total:02} - SHARBH TRINITY - VERSION {}",
            loaded.facts.version
        ),
    );
    // Title
    draw_text(
        &mut s,
        "F2",
        19.0,
        36.0,
        472.0,
        "0.973 0.980 0.988",
        &slide.title,
    );
    // Lead
    draw_text(
        &mut s,
        "F1",
        10.5,
        36.0,
        452.0,
        "0.796 0.835 0.882",
        &slide.lead,
    );

    // Native vector SVG diagram inside marked /Figure content block
    let _ = writeln!(s, "/Figure << /MCID 0 >> BDC");
    let _ = writeln!(
        s,
        "q {HERO_X0:.2} {HERO_Y0:.2} {HERO_W:.2} {HERO_H:.2} re W n"
    );
    for op in parse_svg_ops(&slide.svg_content) {
        emit_svg_op(&mut s, op);
    }
    let _ = writeln!(s, "Q");
    let _ = writeln!(s, "EMC");

    // Bullets
    let mut by = 118.0f32;
    for b in &slide.bullets {
        draw_text(
            &mut s,
            "F1",
            9.5,
            36.0,
            by,
            "0.973 0.980 0.988",
            &format!("- {b}"),
        );
        by -= 16.0;
    }

    // Provenance Rail
    draw_text(
        &mut s,
        "F2",
        7.5,
        808.0,
        494.0,
        "0.580 0.639 0.722",
        "PROVENANCE RAIL",
    );
    let tier_rgb = match slide.epistemic_tier.as_str() {
        "shipped_001" => "0.290 0.871 0.502",
        "target_budget" => "0.961 0.620 0.043",
        "target_model_pre_revenue" => "0.918 0.345 0.047",
        "product_concept" => "0.220 0.741 0.973",
        _ => "0.796 0.835 0.882",
    };
    let tier_label = format_epistemic_label(&slide.epistemic_tier);
    draw_text(&mut s, "F2", 8.5, 808.0, 470.0, tier_rgb, tier_label);

    let mut fy = 438.0f32;
    for key in &slide.telemetry_refs {
        let (lbl, val) = loaded.resolve_fact(key);
        draw_text(
            &mut s,
            "F2",
            7.0,
            808.0,
            fy,
            "0.580 0.639 0.722",
            &lbl.to_ascii_uppercase(),
        );
        draw_text(
            &mut s,
            "F3",
            10.5,
            808.0,
            fy - 14.0,
            "0.973 0.980 0.988",
            &val,
        );
        fy -= 40.0;
    }

    // Disclaimer footer
    draw_text(
        &mut s,
        "F1",
        7.5,
        20.0,
        18.0,
        "0.580 0.639 0.722",
        &loaded.deck.disclaimer,
    );
    s
}

#[inline]
fn map_x(sx: f32) -> f32 {
    HERO_X0 + sx * HERO_SCALE
}

#[inline]
fn map_y(sy: f32) -> f32 {
    HERO_Y0 + (720.0 - sy) * HERO_SCALE
}

#[inline]
fn fmt_rgb(c: [u8; 4]) -> String {
    format!(
        "{:.3} {:.3} {:.3}",
        c[0] as f32 / 255.0,
        c[1] as f32 / 255.0,
        c[2] as f32 / 255.0
    )
}

fn emit_svg_op(out: &mut String, op: SvgOp) {
    match op {
        SvgOp::Rect {
            x,
            y,
            w,
            h,
            rx,
            fill,
            stroke,
            stroke_w,
            dashed,
        } => {
            if (fill.is_none() && stroke.is_none())
                || ![x, y, w, h, rx, stroke_w].into_iter().all(f32::is_finite)
                || w <= 0.0
                || h <= 0.0
            {
                return;
            }
            let px = map_x(x);
            let py = map_y(y + h);
            let pw = w * HERO_SCALE;
            let ph = h * HERO_SCALE;
            let pr = (rx * HERO_SCALE).max(0.0).min(pw * 0.5).min(ph * 0.5);
            if dashed {
                let _ = write!(out, "q [3 2] 0 d ");
            }
            if let Some(fc) = fill {
                let _ = write!(out, "{} rg ", fmt_rgb(fc));
            }
            if let Some(sc) = stroke {
                let _ = write!(
                    out,
                    "{} RG {:.2} w ",
                    fmt_rgb(sc),
                    (stroke_w * HERO_SCALE).max(0.35)
                );
            }
            append_rounded_rect_path(out, px, py, pw, ph, pr);
            match (fill.is_some(), stroke.is_some()) {
                (true, true) => {
                    let _ = write!(out, "B");
                }
                (true, false) => {
                    let _ = write!(out, "f");
                }
                (false, true) => {
                    let _ = write!(out, "S");
                }
                (false, false) => {}
            }
            if dashed {
                let _ = writeln!(out, " Q");
            } else {
                let _ = writeln!(out);
            }
        }
        SvgOp::Circle {
            cx,
            cy,
            r,
            fill,
            stroke,
            stroke_w,
        } => {
            if (fill.is_none() && stroke.is_none())
                || ![cx, cy, r, stroke_w].into_iter().all(f32::is_finite)
                || r <= 0.0
            {
                return;
            }
            let px = map_x(cx);
            let py = map_y(cy);
            let pr = r * HERO_SCALE;
            let k = pr * BEZIER_K;
            if let Some(fc) = fill {
                let _ = write!(out, "{} rg ", fmt_rgb(fc));
            }
            if let Some(sc) = stroke {
                let _ = write!(
                    out,
                    "{} RG {:.2} w ",
                    fmt_rgb(sc),
                    (stroke_w * HERO_SCALE).max(0.35)
                );
            }
            let _ = write!(
                out,
                "{:.2} {:.2} m {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c h ",
                px + pr,
                py,
                px + pr,
                py + k,
                px + k,
                py + pr,
                px,
                py + pr,
                px - k,
                py + pr,
                px - pr,
                py + k,
                px - pr,
                py,
                px - pr,
                py - k,
                px - k,
                py - pr,
                px,
                py - pr,
                px + k,
                py - pr,
                px + pr,
                py - k,
                px + pr,
                py,
            );
            match (fill.is_some(), stroke.is_some()) {
                (true, true) => {
                    let _ = writeln!(out, "B");
                }
                (true, false) => {
                    let _ = writeln!(out, "f");
                }
                (false, true) => {
                    let _ = writeln!(out, "S");
                }
                (false, false) => {}
            }
        }
        SvgOp::Line {
            x1,
            y1,
            x2,
            y2,
            stroke,
            stroke_w,
            dashed,
        } => {
            if ![x1, y1, x2, y2, stroke_w].into_iter().all(f32::is_finite) {
                return;
            }
            if dashed {
                let _ = writeln!(
                    out,
                    "q [3 2] 0 d {} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S Q",
                    fmt_rgb(stroke),
                    (stroke_w * HERO_SCALE).max(0.35),
                    map_x(x1),
                    map_y(y1),
                    map_x(x2),
                    map_y(y2),
                );
            } else {
                let _ = writeln!(
                    out,
                    "{} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S",
                    fmt_rgb(stroke),
                    (stroke_w * HERO_SCALE).max(0.35),
                    map_x(x1),
                    map_y(y1),
                    map_x(x2),
                    map_y(y2),
                );
            }
        }
        SvgOp::Polygon { points, fill } => {
            if points.len() < 3
                || !points
                    .iter()
                    .all(|&(px, py)| px.is_finite() && py.is_finite())
            {
                return;
            }
            if let Some(&(fx, fy)) = points.first() {
                let _ = write!(
                    out,
                    "{} rg {:.2} {:.2} m",
                    fmt_rgb(fill),
                    map_x(fx),
                    map_y(fy)
                );
                for &(px, py) in points.iter().skip(1) {
                    let _ = write!(out, " {:.2} {:.2} l", map_x(px), map_y(py));
                }
                let _ = writeln!(out, " h f");
            }
        }
        SvgOp::Text {
            x,
            y,
            size,
            fill,
            anchor,
            font_family,
            font_weight,
            text,
        } => {
            if text.is_empty() || ![x, y, size].into_iter().all(f32::is_finite) || size <= 0.0 {
                return;
            }
            let is_mono = font_family.to_ascii_lowercase().contains("mono");
            let is_bold = font_weight >= 600;
            let font = match (is_mono, is_bold) {
                (true, true) => "F3",
                (true, false) => "F4",
                (false, true) => "F2",
                (false, false) => "F1",
            };
            let pt_size = (size * HERO_SCALE).max(4.5);
            let width_pt = estimate_text_width_pt(&text, pt_size, is_mono, is_bold);
            let px = match anchor.as_str() {
                "middle" => map_x(x) - width_pt * 0.5,
                "end" => map_x(x) - width_pt,
                _ => map_x(x),
            };
            let py = map_y(y);
            draw_text(out, font, pt_size, px, py, &fmt_rgb(fill), &text);
        }
    }
}

fn append_rounded_rect_path(out: &mut String, x: f32, y: f32, w: f32, h: f32, r: f32) {
    if r <= 0.1 {
        let _ = write!(out, "{x:.2} {y:.2} {w:.2} {h:.2} re ");
        return;
    }
    let k = r * BEZIER_K;
    let _ = write!(
        out,
        "{:.2} {:.2} m {:.2} {:.2} l {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c \
{:.2} {:.2} l {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c \
{:.2} {:.2} l {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c \
{:.2} {:.2} l {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c h ",
        x + r,
        y,
        x + w - r,
        y,
        x + w - r + k,
        y,
        x + w,
        y + r - k,
        x + w,
        y + r,
        x + w,
        y + h - r,
        x + w,
        y + h - r + k,
        x + w - r + k,
        y + h,
        x + w - r,
        y + h,
        x + r,
        y + h,
        x + r - k,
        y + h,
        x,
        y + h - r + k,
        x,
        y + h - r,
        x,
        y + r,
        x,
        y + r - k,
        x + r - k,
        y,
        x + r,
        y,
    );
}

fn estimate_text_width_pt(text: &str, pt_size: f32, is_mono: bool, is_bold: bool) -> f32 {
    if is_mono {
        return (text.chars().count() as f32) * pt_size * 0.60;
    }
    let bold_factor = if is_bold { 1.05 } else { 1.0 };
    let units: f32 = text
        .chars()
        .map(|ch| match ch {
            'i' | 'l' | 'I' | 'j' | '.' | ',' | ':' | ';' | '!' | '·' | '\'' | '|' => 0.28,
            'f' | 'r' | 't' | '-' | '(' | ')' | '/' | ' ' => 0.33,
            'm' | 'w' | 'M' | 'W' | '@' | '%' => 0.82,
            'A'..='Z' => 0.66,
            '0'..='9' | '$' | '+' | '=' => 0.56,
            _ => 0.52,
        })
        .sum();
    units * pt_size * bold_factor
}

fn draw_text(out: &mut String, font: &str, size: f32, x: f32, y: f32, rgb: &str, text: &str) {
    let _ = writeln!(
        out,
        "BT {rgb} rg /{font} {size:.2} Tf {x:.2} {y:.2} Td ({}) Tj ET",
        pdf_escape(text)
    );
}

fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn pdf_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_invisible_format_char(ch) {
            continue;
        }
        match ch {
            '·' => {
                out.push_str("\\267");
                continue;
            }
            '•' => {
                out.push_str("\\225");
                continue;
            }
            '—' | '–' => {
                out.push('-');
                continue;
            }
            '☠' => {
                out.push('*');
                continue;
            }
            '\r' | '\n' | '\t' | '\u{0085}' | '\u{2028}' | '\u{2029}' => {
                out.push(' ');
                continue;
            }
            c if c.is_control() => continue,
            _ => {}
        }
        let safe = if ch.is_ascii() { ch } else { ' ' };
        match safe {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>, PitchError> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_svg_op_skips_non_finite_and_degenerate_geometry() {
        let mut out = String::new();
        emit_svg_op(
            &mut out,
            SvgOp::Rect {
                x: f32::NAN,
                y: 0.0,
                w: 10.0,
                h: 10.0,
                rx: 0.0,
                fill: Some([255, 255, 255, 255]),
                stroke: None,
                stroke_w: 1.0,
                dashed: false,
            },
        );
        emit_svg_op(
            &mut out,
            SvgOp::Circle {
                cx: 10.0,
                cy: 10.0,
                r: -5.0,
                fill: Some([255, 255, 255, 255]),
                stroke: None,
                stroke_w: 1.0,
            },
        );
        emit_svg_op(
            &mut out,
            SvgOp::Line {
                x1: 0.0,
                y1: f32::INFINITY,
                x2: 10.0,
                y2: 10.0,
                stroke: [255, 255, 255, 255],
                stroke_w: 1.0,
                dashed: false,
            },
        );
        emit_svg_op(
            &mut out,
            SvgOp::Polygon {
                points: vec![(0.0, 0.0), (10.0, 10.0)],
                fill: [255, 255, 255, 255],
            },
        );
        assert!(out.is_empty(), "expected empty stream, got: {out}");
    }

    #[test]
    fn pdf_escape_strips_invisibles_and_controls_and_escapes_parens() {
        let escaped = pdf_escape("A(b)\\c\0\u{202E}\u{E0001}\u{2028}d");
        assert_eq!(escaped, "A\\(b\\)\\\\c d");
    }
}
