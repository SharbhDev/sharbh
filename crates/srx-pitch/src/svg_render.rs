//! Clean-room pure-Rust `Register A` SVG-subset parser and `1280x720` RGBA rasterizer.

use crate::deck::{LoadedPitch, PitchSlide, format_epistemic_label};
use crate::error::PitchError;
use crate::png::encode_rgba_png;
use srx_font::latin::{FontStyle, FontWeight, GlyphMetricMode, build_latin_and_symbols};
use srx_font::outline::{Contour, UPEM};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const HERO_WIDTH: u32 = 1280;
pub const HERO_HEIGHT: u32 = 720;
pub const FRAME_WIDTH: u32 = 1920;
pub const FRAME_HEIGHT: u32 = 1080;

#[derive(Debug, Clone)]
struct FlattenedGlyph {
    advance_em: f32,
    bbox: [f32; 4], // min_x, min_y, max_x, max_y in em (screen-down Y)
    rings: Vec<Vec<(f32, f32)>>,
}

struct FontFace {
    glyphs: BTreeMap<char, FlattenedGlyph>,
}

struct FontAtlas {
    sans_reg: FontFace,
    sans_bold: FontFace,
    mono_reg: FontFace,
    mono_bold: FontFace,
}

impl FontAtlas {
    fn face(&self, mono: bool, bold: bool) -> &FontFace {
        match (mono, bold) {
            (false, false) => &self.sans_reg,
            (false, true) => &self.sans_bold,
            (true, false) => &self.mono_reg,
            (true, true) => &self.mono_bold,
        }
    }
}

fn font_atlas() -> &'static FontAtlas {
    static ATLAS: OnceLock<FontAtlas> = OnceLock::new();
    ATLAS.get_or_init(|| FontAtlas {
        sans_reg: build_face(FontWeight::Regular, GlyphMetricMode::Proportional),
        sans_bold: build_face(FontWeight::Bold, GlyphMetricMode::Proportional),
        mono_reg: build_face(FontWeight::Regular, GlyphMetricMode::Mono),
        mono_bold: build_face(FontWeight::Bold, GlyphMetricMode::Mono),
    })
}

fn build_face(weight: FontWeight, mode: GlyphMetricMode) -> FontFace {
    let upem = f32::from(UPEM);
    let mut glyphs = BTreeMap::new();
    for g in build_latin_and_symbols(weight, FontStyle::Upright, mode) {
        let mut rings = Vec::new();
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        for c in &g.outline.contours {
            let ring = flatten_contour(c, upem);
            if ring.len() >= 3 {
                for &(x, y) in &ring {
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);
                }
                rings.push(ring);
            }
        }
        let bbox = if rings.is_empty() {
            [0.0, 0.0, 0.0, 0.0]
        } else {
            [min_x, min_y, max_x, max_y]
        };
        let flat = FlattenedGlyph {
            advance_em: f32::from(g.advance) / upem,
            bbox,
            rings,
        };
        for cp in g.codepoints {
            if let Some(ch) = char::from_u32(cp) {
                glyphs.insert(ch, flat.clone());
            }
        }
    }
    FontFace { glyphs }
}

fn flatten_contour(contour: &Contour, upem: f32) -> Vec<(f32, f32)> {
    let pts = &contour.0;
    let n = pts.len();
    if n < 2 {
        return Vec::new();
    }
    let to_em = |x: f32, y: f32| -> (f32, f32) { (x / upem, -y / upem) };
    let first_on = pts.iter().position(|p| p.on_curve);
    let (start_pt, start_idx) = match first_on {
        Some(idx) => ((f32::from(pts[idx].x), f32::from(pts[idx].y)), idx),
        None => {
            let a = pts[n - 1];
            let b = pts[0];
            (
                (
                    (f32::from(a.x) + f32::from(b.x)) * 0.5,
                    (f32::from(a.y) + f32::from(b.y)) * 0.5,
                ),
                0,
            )
        }
    };
    let mut out = Vec::with_capacity(n * 4);
    let mut cur = start_pt;
    out.push(to_em(cur.0, cur.1));
    let mut step = if first_on.is_some() { 1 } else { 0 };
    while step < n {
        let p = pts[(start_idx + step) % n];
        let pf = (f32::from(p.x), f32::from(p.y));
        if p.on_curve {
            out.push(to_em(pf.0, pf.1));
            cur = pf;
            step += 1;
        } else {
            let next_p = pts[(start_idx + step + 1) % n];
            let end_pf = if next_p.on_curve {
                step += 2;
                (f32::from(next_p.x), f32::from(next_p.y))
            } else {
                step += 1;
                (
                    (pf.0 + f32::from(next_p.x)) * 0.5,
                    (pf.1 + f32::from(next_p.y)) * 0.5,
                )
            };
            const SEGMENTS: usize = 6;
            for s in 1..=SEGMENTS {
                let t = s as f32 / SEGMENTS as f32;
                let omt = 1.0 - t;
                let qx = omt * omt * cur.0 + 2.0 * omt * t * pf.0 + t * t * end_pf.0;
                let qy = omt * omt * cur.1 + 2.0 * omt * t * pf.1 + t * t * end_pf.1;
                out.push(to_em(qx, qy));
            }
            cur = end_pf;
        }
    }
    if first_on.is_none() {
        let p = pts[(start_idx + n - 1) % n];
        if !p.on_curve {
            let pf = (f32::from(p.x), f32::from(p.y));
            const SEGMENTS: usize = 6;
            for s in 1..=SEGMENTS {
                let t = s as f32 / SEGMENTS as f32;
                let omt = 1.0 - t;
                let qx = omt * omt * cur.0 + 2.0 * omt * t * pf.0 + t * t * start_pt.0;
                let qy = omt * omt * cur.1 + 2.0 * omt * t * pf.1 + t * t * start_pt.1;
                out.push(to_em(qx, qy));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub struct TextStyle<'a> {
    pub size: f32,
    pub color: [u8; 4],
    pub anchor: &'a str,
    pub mono: bool,
    pub bold: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SvgOp {
    Rect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        rx: f32,
        fill: Option<[u8; 4]>,
        stroke: Option<[u8; 4]>,
        stroke_w: f32,
        dashed: bool,
    },
    Circle {
        cx: f32,
        cy: f32,
        r: f32,
        fill: Option<[u8; 4]>,
        stroke: Option<[u8; 4]>,
        stroke_w: f32,
    },
    Line {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        stroke: [u8; 4],
        stroke_w: f32,
        dashed: bool,
    },
    Polygon {
        points: Vec<(f32, f32)>,
        fill: [u8; 4],
    },
    Text {
        x: f32,
        y: f32,
        size: f32,
        fill: [u8; 4],
        anchor: String,
        font_family: String,
        font_weight: u16,
        text: String,
    },
}

/// Parses a sanitized `Register A` pitch SVG into ordered vector drawing ops.
#[must_use]
pub fn parse_svg_ops(svg: &str) -> Vec<SvgOp> {
    let mut ops = Vec::new();
    let mut pos = 0usize;
    let bytes = svg.as_bytes();
    while let Some(rel) = svg[pos..].find('<') {
        let start = pos + rel;
        let Some(end_rel) = svg[start..].find('>') else {
            break;
        };
        let end = start + end_rel;
        let inner = svg[start + 1..end].trim();
        pos = end + 1;
        if inner.starts_with('?') || inner.starts_with('!') || inner.starts_with('/') {
            continue;
        }
        let self_closing = inner.ends_with('/');
        let tag_body = inner.trim_end_matches('/').trim();
        let (tag_name, attr_str) = match tag_body.find(|c: char| c.is_whitespace()) {
            Some(sp) => (&tag_body[..sp], &tag_body[sp + 1..]),
            None => (tag_body, ""),
        };
        let attrs = parse_attrs(attr_str);
        match tag_name {
            "rect" => {
                ops.push(SvgOp::Rect {
                    x: parse_f32(&attrs, "x", 0.0),
                    y: parse_f32(&attrs, "y", 0.0),
                    w: parse_f32(&attrs, "width", 0.0),
                    h: parse_f32(&attrs, "height", 0.0),
                    rx: parse_f32(&attrs, "rx", 0.0),
                    fill: attrs.get("fill").and_then(|v| parse_color(v)),
                    stroke: attrs.get("stroke").and_then(|v| parse_color(v)),
                    stroke_w: parse_f32(&attrs, "stroke-width", 1.0),
                    dashed: attrs.contains_key("stroke-dasharray"),
                });
            }
            "circle" => {
                ops.push(SvgOp::Circle {
                    cx: parse_f32(&attrs, "cx", 0.0),
                    cy: parse_f32(&attrs, "cy", 0.0),
                    r: parse_f32(&attrs, "r", 0.0),
                    fill: attrs.get("fill").and_then(|v| parse_color(v)),
                    stroke: attrs.get("stroke").and_then(|v| parse_color(v)),
                    stroke_w: parse_f32(&attrs, "stroke-width", 1.0),
                });
            }
            "line" => {
                let stroke = attrs
                    .get("stroke")
                    .and_then(|v| parse_color(v))
                    .unwrap_or([0x94, 0xA3, 0xB8, 0xFF]);
                ops.push(SvgOp::Line {
                    x1: parse_f32(&attrs, "x1", 0.0),
                    y1: parse_f32(&attrs, "y1", 0.0),
                    x2: parse_f32(&attrs, "x2", 0.0),
                    y2: parse_f32(&attrs, "y2", 0.0),
                    stroke,
                    stroke_w: parse_f32(&attrs, "stroke-width", 2.0),
                    dashed: attrs.contains_key("stroke-dasharray"),
                });
            }
            "polygon" => {
                if let Some(points_raw) = attrs.get("points")
                    && let Some(fill) = attrs.get("fill").and_then(|v| parse_color(v))
                {
                    let points = parse_points(points_raw);
                    if points.len() >= 3 {
                        ops.push(SvgOp::Polygon { points, fill });
                    }
                }
            }
            "text" if !self_closing => {
                let close_tag = "</text>";
                if let Some(close_rel) = svg[pos..].find(close_tag) {
                    let text_raw = &svg[pos..pos + close_rel];
                    let text = decode_xml_entities(text_raw).trim().to_owned();
                    pos += close_rel + close_tag.len();
                    let font_weight = attrs
                        .get("font-weight")
                        .map(|w| match w.trim() {
                            "bold" => 700,
                            "normal" => 400,
                            other => other.parse::<u16>().unwrap_or(400),
                        })
                        .unwrap_or(400);
                    ops.push(SvgOp::Text {
                        x: parse_f32(&attrs, "x", 0.0),
                        y: parse_f32(&attrs, "y", 0.0),
                        size: parse_f32(&attrs, "font-size", 18.0),
                        fill: attrs
                            .get("fill")
                            .and_then(|v| parse_color(v))
                            .unwrap_or([0xF8, 0xFA, 0xFC, 0xFF]),
                        anchor: attrs
                            .get("text-anchor")
                            .cloned()
                            .unwrap_or_else(|| "start".to_owned()),
                        font_family: attrs
                            .get("font-family")
                            .cloned()
                            .unwrap_or_else(|| "sans-serif".to_owned()),
                        font_weight,
                        text,
                    });
                }
            }
            _ => {}
        }
        if pos >= bytes.len() {
            break;
        }
    }
    ops
}

#[derive(Debug, Clone)]
pub struct Canvas {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct RectStyle {
    pub rx: f32,
    pub fill: Option<[u8; 4]>,
    pub stroke: Option<[u8; 4]>,
    pub stroke_w: f32,
}

#[derive(Debug, Clone, Copy)]
pub struct LineStyle {
    pub color: [u8; 4],
    pub width: f32,
    pub dashed: bool,
}

impl Canvas {
    #[must_use]
    pub fn new(width: u32, height: u32, bg: [u8; 4]) -> Self {
        let count = (width as usize) * (height as usize);
        let mut rgba = Vec::with_capacity(count * 4);
        for _ in 0..count {
            rgba.extend_from_slice(&bg);
        }
        Self {
            width,
            height,
            rgba,
        }
    }

    pub fn blend_pixel(&mut self, x: i32, y: i32, color: [u8; 4]) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        let alpha = color[3] as f32 / 255.0;
        let inv = 1.0 - alpha;
        self.rgba[idx] = (color[0] as f32 * alpha + self.rgba[idx] as f32 * inv).round() as u8;
        self.rgba[idx + 1] =
            (color[1] as f32 * alpha + self.rgba[idx + 1] as f32 * inv).round() as u8;
        self.rgba[idx + 2] =
            (color[2] as f32 * alpha + self.rgba[idx + 2] as f32 * inv).round() as u8;
        self.rgba[idx + 3] = 255;
    }

    pub fn fill_rounded_rect(&mut self, x: f32, y: f32, w: f32, h: f32, style: RectStyle) {
        let r = style.rx.max(0.0).min(w * 0.5).min(h * 0.5);
        let pad = style.stroke_w.ceil() as i32 + 1;
        let x0 = (x.floor() as i32 - pad).max(0);
        let y0 = (y.floor() as i32 - pad).max(0);
        let x1 = ((x + w).ceil() as i32 + pad).min(self.width as i32);
        let y1 = ((y + h).ceil() as i32 + pad).min(self.height as i32);
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5 - r;
        let hh = h * 0.5 - r;

        for py in y0..y1 {
            for px in x0..x1 {
                let dx = ((px as f32 + 0.5) - cx).abs() - hw;
                let dy = ((py as f32 + 0.5) - cy).abs() - hh;
                let ox = dx.max(0.0);
                let oy = dy.max(0.0);
                let dist = (ox * ox + oy * oy).sqrt() + dx.max(dy).min(0.0) - r;
                if let Some(fc) = style.fill
                    && dist <= 0.0
                {
                    self.blend_pixel(px, py, fc);
                }
                if let Some(sc) = style.stroke
                    && style.stroke_w > 0.0
                    && dist.abs() <= style.stroke_w * 0.5
                {
                    self.blend_pixel(px, py, sc);
                }
            }
        }
    }

    pub fn fill_circle(
        &mut self,
        cx: f32,
        cy: f32,
        r: f32,
        fill: Option<[u8; 4]>,
        stroke: Option<[u8; 4]>,
        stroke_w: f32,
    ) {
        let pad = (r + stroke_w).ceil() as i32 + 1;
        let x0 = (cx.floor() as i32 - pad).max(0);
        let y0 = (cy.floor() as i32 - pad).max(0);
        let x1 = (cx.ceil() as i32 + pad).min(self.width as i32);
        let y1 = (cy.ceil() as i32 + pad).min(self.height as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let dy = (py as f32 + 0.5) - cy;
                let dist = (dx * dx + dy * dy).sqrt() - r;
                if let Some(fc) = fill
                    && dist <= 0.0
                {
                    self.blend_pixel(px, py, fc);
                }
                if let Some(sc) = stroke
                    && stroke_w > 0.0
                    && dist.abs() <= stroke_w * 0.5
                {
                    self.blend_pixel(px, py, sc);
                }
            }
        }
    }

    pub fn draw_line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, color: [u8; 4], width: f32) {
        self.draw_line_styled(
            x1,
            y1,
            x2,
            y2,
            LineStyle {
                color,
                width,
                dashed: false,
            },
        );
    }

    pub fn draw_line_styled(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, style: LineStyle) {
        let dx = x2 - x1;
        let dy = y2 - y1;
        let dist = (dx * dx + dy * dy).sqrt();
        let steps = dist.ceil().max(1.0) as i32;
        let r = (style.width * 0.5).max(0.5);
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            if style.dashed && ((t * dist) % 16.0) > 9.0 {
                continue;
            }
            let px = x1 + dx * t;
            let py = y1 + dy * t;
            let ir = r.ceil() as i32;
            for oy in -ir..=ir {
                for ox in -ir..=ir {
                    if ((ox * ox + oy * oy) as f32) <= r * r + 0.25 {
                        self.blend_pixel(
                            px.round() as i32 + ox,
                            py.round() as i32 + oy,
                            style.color,
                        );
                    }
                }
            }
        }
    }

    pub fn stroke_dashed_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color: [u8; 4],
        width: f32,
    ) {
        let st = LineStyle {
            color,
            width,
            dashed: true,
        };
        self.draw_line_styled(x, y, x + w, y, st);
        self.draw_line_styled(x + w, y, x + w, y + h, st);
        self.draw_line_styled(x + w, y + h, x, y + h, st);
        self.draw_line_styled(x, y + h, x, y, st);
    }

    pub fn fill_polygon(&mut self, pts: &[(f32, f32)], fill: [u8; 4]) {
        if pts.len() < 3 {
            return;
        }
        let mut min_y = f32::MAX;
        let mut max_y = f32::MIN;
        for &(_, y) in pts {
            min_y = min_y.min(y);
            max_y = max_y.max(y);
        }
        let y0 = (min_y.floor() as i32).max(0);
        let y1 = (max_y.ceil() as i32).min(self.height as i32 - 1);
        for y in y0..=y1 {
            let fy = y as f32 + 0.5;
            let mut xs = Vec::new();
            for i in 0..pts.len() {
                let (ax, ay) = pts[i];
                let (bx, by) = pts[(i + 1) % pts.len()];
                if (ay <= fy && by > fy) || (by <= fy && ay > fy) {
                    let t = (fy - ay) / (by - ay);
                    xs.push(ax + t * (bx - ax));
                }
            }
            xs.sort_by(f32::total_cmp);
            let mut k = 0;
            while k + 1 < xs.len() {
                let x_start = (xs[k].floor() as i32).max(0);
                let x_end = (xs[k + 1].ceil() as i32).min(self.width as i32 - 1);
                for x in x_start..=x_end {
                    self.blend_pixel(x, y, fill);
                }
                k += 2;
            }
        }
    }

    pub fn draw_text(
        &mut self,
        text: &str,
        x: f32,
        y: f32,
        size: f32,
        color: [u8; 4],
        anchor: &str,
    ) {
        let glyph_h = (size * 0.70).max(5.0);
        let base_w = (size * 0.42).max(3.0);
        let base_adv = (size * 0.49).max(4.0);
        let narrow_adv = (size * 0.34).max(2.5);
        let char_adv = |ch: char| -> f32 {
            if matches!(ch, 'I' | 'i' | '1' | '.' | ',' | ':' | '·' | ' ') {
                narrow_adv
            } else {
                base_adv
            }
        };
        let total_w: f32 = text.chars().map(char_adv).sum();
        let mut cursor_x = match anchor {
            "middle" => x - total_w * 0.5,
            "end" => x - total_w,
            _ => x,
        };
        let y_top = y - glyph_h * 0.88;

        for ch in text.chars() {
            let adv = char_adv(ch);
            let glyph_w = if matches!(ch, 'I' | 'i' | '1' | '.' | ',' | ':' | '·') {
                (base_w * 0.78).max(2.0)
            } else {
                base_w
            };
            let gx0 = cursor_x + (adv - glyph_w) * 0.5;
            let glyph = glyph_5x7(ch);
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 == 1 {
                        let px0 = gx0 + (col as f32 / 5.0) * glyph_w;
                        let px1 = gx0 + ((col + 1) as f32 / 5.0) * glyph_w;
                        let py0 = y_top + (row as f32 / 7.0) * glyph_h;
                        let py1 = y_top + ((row + 1) as f32 / 7.0) * glyph_h;
                        let ix0 = px0.floor() as i32;
                        let ix1 = px1.ceil() as i32;
                        let iy0 = py0.floor() as i32;
                        let iy1 = py1.ceil() as i32;
                        for py in iy0..iy1 {
                            let cov_y = (py1.min((py + 1) as f32) - py0.max(py as f32)).max(0.0);
                            for px in ix0..ix1 {
                                let cov_x =
                                    (px1.min((px + 1) as f32) - px0.max(px as f32)).max(0.0);
                                let cov = (cov_x * cov_y).clamp(0.0, 1.0);
                                if cov > 0.02 {
                                    let a = ((color[3] as f32) * cov).round() as u8;
                                    self.blend_pixel(px, py, [color[0], color[1], color[2], a]);
                                }
                            }
                        }
                    }
                }
            }
            cursor_x += adv;
        }
    }

    #[must_use]
    pub fn measure_vector_text(text: &str, size: f32, mono: bool, bold: bool) -> f32 {
        let face = font_atlas().face(mono, bold);
        text.chars()
            .map(|ch| {
                face.glyphs
                    .get(&ch)
                    .map(|g| g.advance_em * size)
                    .unwrap_or(size * 0.49)
            })
            .sum()
    }

    pub fn draw_vector_text(&mut self, text: &str, x: f32, y: f32, style: TextStyle<'_>) {
        let face = font_atlas().face(style.mono, style.bold);
        let total_w = Self::measure_vector_text(text, style.size, style.mono, style.bold);
        let mut cursor_x = match style.anchor {
            "middle" => x - total_w * 0.5,
            "end" => x - total_w,
            _ => x,
        };
        let mut xs: Vec<(f32, i32)> = Vec::with_capacity(32);
        let mut cov_row: Vec<f32> = Vec::new();
        let canvas_w = self.width as i32;
        let canvas_h = self.height as i32;

        for ch in text.chars() {
            let Some(glyph) = face.glyphs.get(&ch) else {
                let fallback = ch.to_string();
                self.draw_text(&fallback, cursor_x, y, style.size, style.color, "start");
                cursor_x += style.size * 0.49;
                continue;
            };
            let adv = glyph.advance_em * style.size;
            if !glyph.rings.is_empty() {
                let ix0 = (cursor_x + glyph.bbox[0] * style.size).floor().max(0.0) as i32;
                let ix1 = (cursor_x + glyph.bbox[2] * style.size)
                    .ceil()
                    .min(canvas_w as f32) as i32;
                let iy0 = (y + glyph.bbox[1] * style.size).floor().max(0.0) as i32;
                let iy1 = (y + glyph.bbox[3] * style.size).ceil().min(canvas_h as f32) as i32;
                if ix1 > ix0 && iy1 > iy0 {
                    let row_w = (ix1 - ix0) as usize;
                    cov_row.resize(row_w, 0.0);
                    for py in iy0..iy1 {
                        cov_row.fill(0.0);
                        for sub in 0..4 {
                            let sy = py as f32 + (sub as f32 + 0.5) * 0.25;
                            xs.clear();
                            for ring in &glyph.rings {
                                let rn = ring.len();
                                for i in 0..rn {
                                    let (ax, ay) = ring[i];
                                    let (bx, by) = ring[(i + 1) % rn];
                                    let y0 = y + ay * style.size;
                                    let y1 = y + by * style.size;
                                    if (y0 <= sy && y1 > sy) || (y1 <= sy && y0 > sy) {
                                        let t = (sy - y0) / (y1 - y0);
                                        let xi = cursor_x + (ax + t * (bx - ax)) * style.size;
                                        let dir = if y0 <= sy && y1 > sy { 1 } else { -1 };
                                        xs.push((xi, dir));
                                    }
                                }
                            }
                            xs.sort_by(|a, b| a.0.total_cmp(&b.0));
                            let mut winding = 0i32;
                            let mut span_start = 0.0f32;
                            for &(xi, dir) in &xs {
                                let prev = winding;
                                winding += dir;
                                if prev == 0 && winding != 0 {
                                    span_start = xi;
                                } else if prev != 0 && winding == 0 {
                                    let s0 = span_start.max(ix0 as f32);
                                    let s1 = xi.min(ix1 as f32);
                                    if s1 > s0 {
                                        let px_start = s0.floor() as i32;
                                        let px_end = (s1.ceil() as i32).min(ix1);
                                        for px in px_start..px_end {
                                            let ov = (s1.min((px + 1) as f32) - s0.max(px as f32))
                                                .max(0.0);
                                            cov_row[(px - ix0) as usize] += ov * 0.25;
                                        }
                                    }
                                }
                            }
                        }
                        for (dx, &cov) in cov_row.iter().enumerate() {
                            if cov > 0.01 {
                                let a =
                                    (f32::from(style.color[3]) * cov.clamp(0.0, 1.0)).round() as u8;
                                self.blend_pixel(
                                    ix0 + dx as i32,
                                    py,
                                    [style.color[0], style.color[1], style.color[2], a],
                                );
                            }
                        }
                    }
                }
            }
            cursor_x += adv;
        }
    }

    pub fn draw_svg_ops_scaled(&mut self, ops: &[SvgOp], ox: f32, oy: f32, scale: f32) {
        for op in ops {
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
                    let sx = ox + *x * scale;
                    let sy = oy + *y * scale;
                    let sw = *w * scale;
                    let sh = *h * scale;
                    if *dashed {
                        if let Some(fc) = *fill {
                            self.fill_rounded_rect(
                                sx,
                                sy,
                                sw,
                                sh,
                                RectStyle {
                                    rx: *rx * scale,
                                    fill: Some(fc),
                                    stroke: None,
                                    stroke_w: 0.0,
                                },
                            );
                        }
                        if let Some(sc) = *stroke {
                            self.stroke_dashed_rect(
                                sx,
                                sy,
                                sw,
                                sh,
                                sc,
                                (*stroke_w * scale).max(1.0),
                            );
                        }
                    } else {
                        self.fill_rounded_rect(
                            sx,
                            sy,
                            sw,
                            sh,
                            RectStyle {
                                rx: *rx * scale,
                                fill: *fill,
                                stroke: *stroke,
                                stroke_w: if stroke.is_some() {
                                    (*stroke_w * scale).max(1.5)
                                } else {
                                    0.0
                                },
                            },
                        );
                    }
                }
                SvgOp::Circle {
                    cx,
                    cy,
                    r,
                    fill,
                    stroke,
                    stroke_w,
                } => self.fill_circle(
                    ox + *cx * scale,
                    oy + *cy * scale,
                    *r * scale,
                    *fill,
                    *stroke,
                    *stroke_w * scale,
                ),
                SvgOp::Line {
                    x1,
                    y1,
                    x2,
                    y2,
                    stroke,
                    stroke_w,
                    dashed,
                } => self.draw_line_styled(
                    ox + *x1 * scale,
                    oy + *y1 * scale,
                    ox + *x2 * scale,
                    oy + *y2 * scale,
                    LineStyle {
                        color: *stroke,
                        width: (*stroke_w * scale).max(1.0),
                        dashed: *dashed,
                    },
                ),
                SvgOp::Polygon { points, fill } => {
                    let scaled: Vec<(f32, f32)> = points
                        .iter()
                        .map(|&(px, py)| (ox + px * scale, oy + py * scale))
                        .collect();
                    self.fill_polygon(&scaled, *fill);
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
                    let mono = font_family.to_ascii_lowercase().contains("mono");
                    let bold = *font_weight >= 600;
                    self.draw_vector_text(
                        text,
                        ox + *x * scale,
                        oy + *y * scale,
                        TextStyle {
                            size: *size * scale,
                            color: *fill,
                            anchor,
                            mono,
                            bold,
                        },
                    );
                }
            }
        }
    }
}

/// Rasterizes a sanitized `Register A` pitch SVG into a `1280x720` RGBA buffer with `srx-font` typography.
pub fn rasterize_svg(svg: &str) -> Result<Canvas, PitchError> {
    let mut canvas = Canvas::new(HERO_WIDTH, HERO_HEIGHT, [0x0D, 0x11, 0x17, 0xFF]);
    let ops = parse_svg_ops(svg);
    canvas.draw_svg_ops_scaled(&ops, 0.0, 0.0, 1.0);
    Ok(canvas)
}

pub fn render_svg_to_png(svg: &str) -> Result<Vec<u8>, PitchError> {
    let canvas = rasterize_svg(svg)?;
    encode_rgba_png(canvas.width, canvas.height, &canvas.rgba)
}

/// Renders a Full HD `1920x1080` Two-Zone Anatomy presentation frame with `srx-font` vector typography.
pub fn render_slide_frame_png(
    loaded: &LoadedPitch,
    slide: &PitchSlide,
    num: usize,
    total: usize,
) -> Result<Vec<u8>, PitchError> {
    let mut canvas = Canvas::new(FRAME_WIDTH, FRAME_HEIGHT, [0x0D, 0x11, 0x17, 0xFF]);

    // Top ember accent bar.
    canvas.fill_rounded_rect(
        0.0,
        0.0,
        FRAME_WIDTH as f32,
        4.0,
        RectStyle {
            rx: 0.0,
            fill: Some([0xEA, 0x58, 0x0C, 0xFF]),
            stroke: None,
            stroke_w: 0.0,
        },
    );

    // Left Hero Zone (80% width): x=40, y=28, w=1528, h=972.
    canvas.fill_rounded_rect(
        40.0,
        28.0,
        1528.0,
        972.0,
        RectStyle {
            rx: 16.0,
            fill: Some([0x16, 0x1D, 0x29, 0xFF]),
            stroke: Some([0x33, 0x41, 0x55, 0xFF]),
            stroke_w: 2.0,
        },
    );

    // Right Provenance Rail: x=1592, y=28, w=288, h=972.
    canvas.fill_rounded_rect(
        1592.0,
        28.0,
        288.0,
        972.0,
        RectStyle {
            rx: 16.0,
            fill: Some([0x07, 0x0A, 0x0F, 0xFF]),
            stroke: Some([0x47, 0x55, 0x69, 0xFF]),
            stroke_w: 2.0,
        },
    );

    // Eyebrow.
    let eyebrow = format!(
        "SLIDE {num:02} / {total:02} · SHARBH TRINITY · VERSION {}",
        loaded.facts.version
    );
    canvas.draw_vector_text(
        &eyebrow,
        76.0,
        76.0,
        TextStyle {
            size: 16.0,
            color: [0xEA, 0x58, 0x0C, 0xFF],
            anchor: "start",
            mono: true,
            bold: true,
        },
    );

    // Title with auto-fit so long titles never clip.
    let mut title_size = 38.0f32;
    while title_size > 26.0
        && Canvas::measure_vector_text(&slide.title, title_size, false, true) > 1452.0
    {
        title_size -= 2.0;
    }
    canvas.draw_vector_text(
        &slide.title,
        76.0,
        126.0,
        TextStyle {
            size: title_size,
            color: [0xF8, 0xFA, 0xFC, 0xFF],
            anchor: "start",
            mono: false,
            bold: true,
        },
    );

    // Lead line with auto-fit.
    let mut lead_size = 21.0f32;
    while lead_size > 15.0
        && Canvas::measure_vector_text(&slide.lead, lead_size, false, false) > 1452.0
    {
        lead_size -= 1.0;
    }
    canvas.draw_vector_text(
        &slide.lead,
        76.0,
        164.0,
        TextStyle {
            size: lead_size,
            color: [0xCB, 0xD5, 0xE1, 0xFF],
            anchor: "start",
            mono: false,
            bold: false,
        },
    );

    // Embedded 16:9 Register A diagram frame (1120x630 = 0.875x of 1280x720).
    let diag_x = 244.0f32;
    let diag_y = 188.0f32;
    let diag_w = 1120.0f32;
    let diag_h = 630.0f32;
    canvas.fill_rounded_rect(
        diag_x - 2.0,
        diag_y - 2.0,
        diag_w + 4.0,
        diag_h + 4.0,
        RectStyle {
            rx: 18.0,
            fill: Some([0x0D, 0x11, 0x17, 0xFF]),
            stroke: Some([0x33, 0x41, 0x55, 0xFF]),
            stroke_w: 2.0,
        },
    );
    let ops = parse_svg_ops(&slide.svg_content);
    canvas.draw_svg_ops_scaled(&ops, diag_x, diag_y, 0.875);

    // Key bullets underneath the diagram.
    let bullet_count = slide.bullets.len();
    let (bullet_size, row_step, start_y) = if bullet_count >= 4 {
        (18.0f32, 31.0f32, 862.0f32)
    } else {
        (20.0f32, 38.0f32, 870.0f32)
    };
    for (idx, bullet) in slide.bullets.iter().enumerate() {
        let by = start_y + (idx as f32) * row_step;
        canvas.fill_circle(
            82.0,
            by - 6.0,
            4.5,
            Some([0xEA, 0x58, 0x0C, 0xFF]),
            None,
            0.0,
        );
        let mut sz = bullet_size;
        while sz > 14.0 && Canvas::measure_vector_text(bullet, sz, false, false) > 1420.0 {
            sz -= 1.0;
        }
        canvas.draw_vector_text(
            bullet,
            100.0,
            by,
            TextStyle {
                size: sz,
                color: [0xF8, 0xFA, 0xFC, 0xFF],
                anchor: "start",
                mono: false,
                bold: false,
            },
        );
    }

    // Provenance Rail header and epistemic badge.
    canvas.draw_vector_text(
        "PROVENANCE RAIL",
        1616.0,
        74.0,
        TextStyle {
            size: 14.0,
            color: [0x94, 0xA3, 0xB8, 0xFF],
            anchor: "start",
            mono: true,
            bold: true,
        },
    );
    let (tier_fg, tier_bg) = match slide.epistemic_tier.as_str() {
        "shipped_001" => ([0x4A, 0xDE, 0x80, 0xFF], [0x0A, 0x24, 0x16, 0xFF]),
        "target_budget" => ([0xF5, 0x9E, 0x0B, 0xFF], [0x26, 0x1A, 0x06, 0xFF]),
        "target_model_pre_revenue" => ([0xEA, 0x58, 0x0C, 0xFF], [0x2A, 0x11, 0x05, 0xFF]),
        "product_concept" => ([0x38, 0xBD, 0xF8, 0xFF], [0x08, 0x20, 0x2E, 0xFF]),
        _ => ([0xCB, 0xD5, 0xE1, 0xFF], [0x1E, 0x29, 0x3B, 0xFF]),
    };
    canvas.fill_rounded_rect(
        1616.0,
        94.0,
        240.0,
        44.0,
        RectStyle {
            rx: 10.0,
            fill: Some(tier_bg),
            stroke: Some(tier_fg),
            stroke_w: 1.5,
        },
    );
    let tier_label = format_epistemic_label(&slide.epistemic_tier);
    let mut tier_size = 13.5f32;
    while tier_size > 10.5 && Canvas::measure_vector_text(tier_label, tier_size, true, true) > 220.0
    {
        tier_size -= 0.5;
    }
    canvas.draw_vector_text(
        tier_label,
        1736.0,
        121.0,
        TextStyle {
            size: tier_size,
            color: tier_fg,
            anchor: "middle",
            mono: true,
            bold: true,
        },
    );

    // Live RepoFacts telemetry cards.
    let mut card_y = 166.0f32;
    for key in &slide.telemetry_refs {
        let (lbl, val) = loaded.resolve_fact(key);
        canvas.fill_rounded_rect(
            1616.0,
            card_y,
            240.0,
            80.0,
            RectStyle {
                rx: 10.0,
                fill: Some([0x0D, 0x11, 0x17, 0xFF]),
                stroke: Some([0x1E, 0x29, 0x3B, 0xFF]),
                stroke_w: 1.5,
            },
        );
        canvas.draw_vector_text(
            &lbl.to_ascii_uppercase(),
            1634.0,
            card_y + 28.0,
            TextStyle {
                size: 12.0,
                color: [0x94, 0xA3, 0xB8, 0xFF],
                anchor: "start",
                mono: true,
                bold: true,
            },
        );
        canvas.draw_vector_text(
            &val,
            1634.0,
            card_y + 62.0,
            TextStyle {
                size: 26.0,
                color: [0xF8, 0xFA, 0xFC, 0xFF],
                anchor: "start",
                mono: true,
                bold: true,
            },
        );
        card_y += 96.0;
    }

    // Bottom rail license and contact chips.
    canvas.fill_rounded_rect(
        1616.0,
        884.0,
        240.0,
        40.0,
        RectStyle {
            rx: 8.0,
            fill: Some([0x0D, 0x11, 0x17, 0xFF]),
            stroke: Some([0x4A, 0xDE, 0x80, 0xFF]),
            stroke_w: 1.2,
        },
    );
    canvas.draw_vector_text(
        "APACHE-2.0 CORE",
        1736.0,
        909.0,
        TextStyle {
            size: 13.0,
            color: [0x4A, 0xDE, 0x80, 0xFF],
            anchor: "middle",
            mono: true,
            bold: true,
        },
    );
    canvas.draw_vector_text(
        &loaded.deck.contact_email,
        1736.0,
        958.0,
        TextStyle {
            size: 13.5,
            color: [0xCB, 0xD5, 0xE1, 0xFF],
            anchor: "middle",
            mono: true,
            bold: false,
        },
    );

    // Disclaimer footer.
    let mut disc_size = 14.5f32;
    while disc_size > 11.0
        && Canvas::measure_vector_text(&loaded.deck.disclaimer, disc_size, false, false) > 1480.0
    {
        disc_size -= 0.5;
    }
    canvas.draw_vector_text(
        &loaded.deck.disclaimer,
        40.0,
        1038.0,
        TextStyle {
            size: disc_size,
            color: [0x94, 0xA3, 0xB8, 0xFF],
            anchor: "start",
            mono: false,
            bold: false,
        },
    );
    canvas.draw_vector_text(
        "sharbh.dev/investors/",
        1880.0,
        1038.0,
        TextStyle {
            size: 15.0,
            color: [0xEA, 0x58, 0x0C, 0xFF],
            anchor: "end",
            mono: true,
            bold: true,
        },
    );

    // Bottom progress bar.
    canvas.fill_rounded_rect(
        0.0,
        1070.0,
        FRAME_WIDTH as f32,
        10.0,
        RectStyle {
            rx: 0.0,
            fill: Some([0x1E, 0x29, 0x3B, 0xFF]),
            stroke: None,
            stroke_w: 0.0,
        },
    );
    let progress_w = (FRAME_WIDTH as f32) * (num as f32 / total.max(1) as f32);
    canvas.fill_rounded_rect(
        0.0,
        1070.0,
        progress_w,
        10.0,
        RectStyle {
            rx: 0.0,
            fill: Some([0xEA, 0x58, 0x0C, 0xFF]),
            stroke: None,
            stroke_w: 0.0,
        },
    );

    encode_rgba_png(canvas.width, canvas.height, &canvas.rgba)
}

fn parse_attrs(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = raw[k_start..i].trim().to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let v_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = raw[v_start..i].to_owned();
        if i < bytes.len() {
            i += 1;
        }
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn parse_f32(attrs: &BTreeMap<String, String>, key: &str, default: f32) -> f32 {
    attrs
        .get(key)
        .and_then(|v| v.trim().trim_end_matches("px").parse::<f32>().ok())
        .unwrap_or(default)
}

fn parse_color(raw: &str) -> Option<[u8; 4]> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("transparent") {
        return None;
    }
    let hex = s.strip_prefix('#')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        3 => {
            let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
            let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
            let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
            Some([r, g, b, 255])
        }
        6 => {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            Some([r, g, b, 255])
        }
        _ => None,
    }
}

fn parse_points(raw: &str) -> Vec<(f32, f32)> {
    let mut pts = Vec::new();
    for pair in raw.split_whitespace() {
        if let Some((xs, ys)) = pair.split_once(',')
            && let (Ok(x), Ok(y)) = (xs.parse::<f32>(), ys.parse::<f32>())
        {
            pts.push((x, y));
        }
    }
    pts
}

fn decode_xml_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#183;", "·")
        .replace("&middot;", "·")
}

#[must_use]
pub fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '$' => [
            0b00100, 0b01111, 0b10100, 0b01110, 0b00101, 0b11110, 0b00100,
        ],
        '&' => [
            0b01100, 0b10010, 0b10100, 0b01000, 0b10101, 0b10010, 0b01101,
        ],
        '!' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100,
        ],
        '?' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b00100, 0b00000, 0b00100,
        ],
        '=' => [
            0b00000, 0b00000, 0b11111, 0b00000, 0b11111, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        '#' => [
            0b01010, 0b01010, 0b11111, 0b01010, 0b11111, 0b01010, 0b01010,
        ],
        '"' => [
            0b01010, 0b01010, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '\'' => [
            0b00100, 0b00100, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '@' => [
            0b01110, 0b10001, 0b10111, 0b10101, 0b10111, 0b10000, 0b01110,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        '·' => [
            0b00000, 0b00000, 0b00000, 0b01100, 0b01100, 0b00000, 0b00000,
        ],
        ',' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100, 0b01000,
        ],
        ':' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000,
        ],
        '-' | '—' | '–' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '%' => [
            0b11001, 0b11010, 0b00010, 0b00100, 0b01000, 0b01011, 0b10011,
        ],
        '<' => [
            0b00010, 0b00100, 0b01000, 0b10000, 0b01000, 0b00100, 0b00010,
        ],
        '>' => [
            0b01000, 0b00100, 0b00010, 0b00001, 0b00010, 0b00100, 0b01000,
        ],
        '(' => [
            0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010,
        ],
        ')' => [
            0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000,
        ],
        '+' => [
            0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000,
        ],
        ' ' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        _ => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
    }
}

#[cfg(test)]
mod color_utf8_tests {
    use super::parse_color;

    #[test]
    fn parse_color_rejects_non_ascii_without_utf8_panic() {
        assert_eq!(parse_color("#\u{00e9}a"), None);
        assert_eq!(parse_color("#\u{1f600}aa"), None);
        assert_eq!(parse_color("#0f8"), Some([0x00, 0xff, 0x88, 255]));
        assert_eq!(parse_color("#123456"), Some([0x12, 0x34, 0x56, 255]));
    }
}
