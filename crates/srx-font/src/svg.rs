//! Minimal pure-Rust SVG-to-TrueType outline compiler for 24x24 Sharbh vector paths.

use crate::ir::{PaintMode, VectorCmd, VectorIter, decode_len};
use crate::outline::{
    ASCENDER, CAP_HEIGHT, Contour, DESCENDER, GlyphOutline, MONO_ADVANCE, NORMAL_ICON_ADVANCE,
    Point, round_i16,
};
use std::f64::consts::PI;

const MAX_DASH_SEGMENTS: usize = 4_096;

/// Icon cell width mode separating Normal (1.5x) and Mono (strict 1-cell) Nerd Fonts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconWidthMode {
    Normal,
    Mono,
}

impl IconWidthMode {
    #[must_use]
    pub const fn icon_advance(self) -> u16 {
        match self {
            Self::Normal => NORMAL_ICON_ADVANCE,
            Self::Mono => MONO_ADVANCE,
        }
    }
}

/// Compiles a 24x24 SVG snippet (`<path d="...">`, `<circle>`, `<rect>`, `<line>`) into a
/// centered TrueType glyph outline scaled for `mode` and `stroke_px`.
#[must_use]
pub fn compile_svg_icon(svg: &str, mode: IconWidthMode, stroke_px: f64) -> GlyphOutline {
    let mut outline = GlyphOutline::empty();
    let advance = f64::from(mode.icon_advance());
    let total_h = f64::from(ASCENDER) - f64::from(DESCENDER);
    let icon_size = match mode {
        IconWidthMode::Mono => (advance * 0.92).min(total_h * 0.60),
        IconWidthMode::Normal => (advance * 0.88).min(total_h * 0.72),
    };
    let scale = icon_size / 24.0;
    let x_off = (advance - icon_size) * 0.5;
    let y_center = f64::from(CAP_HEIGHT) * 0.48;
    let y_top = y_center + icon_size * 0.5;
    let safe_stroke = if stroke_px.is_finite() {
        stroke_px
    } else {
        1.5
    };
    let stroke_w = (safe_stroke * 70.0).clamp(96.0, 170.0);

    let map = |x: f64, y: f64| (x_off + x * scale, y_top - y * scale);

    let mut pos = 0usize;
    let bytes = svg.as_bytes();
    while pos < bytes.len() {
        let Some(lt_rel) = svg[pos..].find('<') else {
            break;
        };
        let lt = pos + lt_rel;
        let Some(gt_rel) = svg[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let tag = svg[lt + 1..gt].trim();
        pos = gt + 1;

        if let Some(rest) = tag.strip_prefix("path")
            && rest.starts_with(char::is_whitespace)
            && let Some(d) = extract_attr(rest, "d")
        {
            compile_path_d(&d, stroke_w, &map, &mut outline);
        } else if let Some(rest) = tag.strip_prefix("circle")
            && rest.starts_with(char::is_whitespace)
        {
            let cx = extract_f64(rest, "cx").unwrap_or(12.0);
            let cy = extract_f64(rest, "cy").unwrap_or(12.0);
            let r = extract_f64(rest, "r").unwrap_or(0.0);
            let (mcx, mcy) = map(cx, cy);
            let mr = r * scale;
            if mr > stroke_w * 0.6 {
                outline.add_ring(mcx, mcy, mr + stroke_w * 0.5, mr - stroke_w * 0.5);
            } else {
                outline.add_circle(mcx, mcy, mr.max(stroke_w * 0.55), true);
            }
        } else if let Some(rest) = tag.strip_prefix("rect")
            && rest.starts_with(char::is_whitespace)
        {
            let x = extract_f64(rest, "x").unwrap_or(0.0);
            let y = extract_f64(rest, "y").unwrap_or(0.0);
            let w = extract_f64(rest, "width").unwrap_or(0.0);
            let h = extract_f64(rest, "height").unwrap_or(0.0);
            let (x0, y1) = map(x, y);
            let (x1, y0) = map(x + w, y + h);
            let pts = [(x0, y0), (x0, y1), (x1, y1), (x1, y0)];
            outline.add_stroke_polyline(&pts, stroke_w, true);
        } else if let Some(rest) = tag.strip_prefix("line")
            && rest.starts_with(char::is_whitespace)
        {
            let x1 = extract_f64(rest, "x1").unwrap_or(0.0);
            let y1 = extract_f64(rest, "y1").unwrap_or(0.0);
            let x2 = extract_f64(rest, "x2").unwrap_or(0.0);
            let y2 = extract_f64(rest, "y2").unwrap_or(0.0);
            let (mx1, my1) = map(x1, y1);
            let (mx2, my2) = map(x2, y2);
            outline.add_stroke_segment(mx1, my1, mx2, my2, stroke_w);
        }
    }

    outline
}

/// Compiles packed `0.25 px` vector IR bytecode into a centered TrueType glyph outline
/// scaled for `mode` and `stroke_px`.
#[must_use]
pub fn compile_ir_icon(bytecode: &[u8], mode: IconWidthMode, stroke_px: f64) -> GlyphOutline {
    let mut outline = GlyphOutline::empty();
    let advance = f64::from(mode.icon_advance());
    let total_h = f64::from(ASCENDER) - f64::from(DESCENDER);
    let icon_size = match mode {
        IconWidthMode::Mono => (advance * 0.92).min(total_h * 0.60),
        IconWidthMode::Normal => (advance * 0.88).min(total_h * 0.72),
    };
    let scale = icon_size / 24.0;
    let x_off = (advance - icon_size) * 0.5;
    let y_center = f64::from(CAP_HEIGHT) * 0.48;
    let y_top = y_center + icon_size * 0.5;
    let safe_stroke = if stroke_px.is_finite() {
        stroke_px
    } else {
        1.5
    };
    let stroke_w = (safe_stroke * 70.0).clamp(96.0, 170.0);
    let map = |x: f64, y: f64| (x_off + x * scale, y_top - y * scale);

    let mut paint = PaintMode::Stroke;
    let mut cur: Vec<(f64, f64)> = Vec::new();
    let mut cx = 0.0_f64;
    let mut cy = 0.0_f64;
    let mut sx = 0.0_f64;
    let mut sy = 0.0_f64;

    let flush =
        |pts: &mut Vec<(f64, f64)>, closed: bool, paint_mode: PaintMode, out: &mut GlyphOutline| {
            if pts.is_empty() {
                return;
            }
            let mapped: Vec<(f64, f64)> = pts.iter().map(|&(x, y)| map(x, y)).collect();
            match paint_mode {
                PaintMode::Stroke => {
                    out.add_stroke_polyline(&mapped, stroke_w, closed);
                }
                PaintMode::StrokeDashed { dash_q, gap_q } => {
                    let dash = f64::from(decode_len(dash_q)) * scale;
                    let gap = f64::from(decode_len(gap_q)) * scale;
                    stroke_dashed_polyline(&mapped, stroke_w, dash, gap, closed, out);
                }
                PaintMode::FillCw | PaintMode::FillCcw => {
                    if mapped.len() >= 3 {
                        let contour = Contour(
                            mapped
                                .iter()
                                .map(|&(x, y)| Point::on(round_i16(x), round_i16(y)))
                                .collect(),
                        );
                        out.push_contour(contour, matches!(paint_mode, PaintMode::FillCw));
                    }
                }
            }
            pts.clear();
        };

    for item in VectorIter::new(bytecode) {
        let Ok(cmd) = item else {
            break;
        };
        match cmd {
            VectorCmd::StyleStroke => {
                flush(&mut cur, false, paint, &mut outline);
                paint = PaintMode::Stroke;
            }
            VectorCmd::StyleStrokeDashed { dash_q, gap_q } => {
                flush(&mut cur, false, paint, &mut outline);
                paint = PaintMode::StrokeDashed { dash_q, gap_q };
            }
            VectorCmd::StyleFillCw => {
                flush(&mut cur, false, paint, &mut outline);
                paint = PaintMode::FillCw;
            }
            VectorCmd::StyleFillCcw => {
                flush(&mut cur, false, paint, &mut outline);
                paint = PaintMode::FillCcw;
            }
            VectorCmd::MoveTo { x, y } => {
                flush(&mut cur, false, paint, &mut outline);
                cx = f64::from(x);
                cy = f64::from(y);
                sx = cx;
                sy = cy;
                cur.push((cx, cy));
            }
            VectorCmd::LineTo { x, y } => {
                cx = f64::from(x);
                cy = f64::from(y);
                cur.push((cx, cy));
            }
            VectorCmd::QuadTo {
                cx: qcx,
                cy: qcy,
                x,
                y,
            } => {
                let (ax2, ay2) = (f64::from(x), f64::from(y));
                sample_quad(
                    cx,
                    cy,
                    f64::from(qcx),
                    f64::from(qcy),
                    ax2,
                    ay2,
                    8,
                    &mut cur,
                );
                cx = ax2;
                cy = ay2;
            }
            VectorCmd::CubicTo {
                c1x,
                c1y,
                c2x,
                c2y,
                x,
                y,
            } => {
                let (ax3, ay3) = (f64::from(x), f64::from(y));
                sample_cubic(
                    cx,
                    cy,
                    f64::from(c1x),
                    f64::from(c1y),
                    f64::from(c2x),
                    f64::from(c2y),
                    ax3,
                    ay3,
                    10,
                    &mut cur,
                );
                cx = ax3;
                cy = ay3;
            }
            VectorCmd::ArcTo {
                rx,
                ry,
                large_arc,
                sweep,
                x,
                y,
            } => {
                let (ax, ay) = (f64::from(x), f64::from(y));
                sample_arc(
                    cx,
                    cy,
                    f64::from(rx).abs(),
                    f64::from(ry).abs(),
                    0.0,
                    large_arc,
                    sweep,
                    ax,
                    ay,
                    &mut cur,
                );
                cx = ax;
                cy = ay;
            }
            VectorCmd::Close => {
                flush(&mut cur, true, paint, &mut outline);
                cx = sx;
                cy = sy;
            }
            VectorCmd::Circle {
                cx: ccx,
                cy: ccy,
                r,
            } => {
                flush(&mut cur, false, paint, &mut outline);
                let (mcx, mcy) = map(f64::from(ccx), f64::from(ccy));
                let mr = f64::from(r) * scale;
                match paint {
                    PaintMode::Stroke => {
                        if mr > stroke_w * 0.6 {
                            outline.add_ring(mcx, mcy, mr + stroke_w * 0.5, mr - stroke_w * 0.5);
                        } else {
                            outline.add_circle(mcx, mcy, mr.max(stroke_w * 0.55), true);
                        }
                    }
                    PaintMode::StrokeDashed { dash_q, gap_q } => {
                        let dash = f64::from(decode_len(dash_q)) * scale;
                        let gap = f64::from(decode_len(gap_q)) * scale;
                        let circ = 2.0 * PI * mr;
                        let step = (dash + gap).max(1.0);
                        if !circ.is_finite() || !step.is_finite() || dash <= 0.0 || circ <= 0.0 {
                            outline.add_ring(mcx, mcy, mr + stroke_w * 0.5, mr - stroke_w * 0.5);
                        } else {
                            let count = ((circ / step).floor().clamp(1.0, MAX_DASH_SEGMENTS as f64))
                                as usize;
                            let span_angle = (2.0 * PI / (count as f64)) * (dash / (dash + gap));
                            let mut pts = Vec::with_capacity(6);
                            for k in 0..count {
                                let a0 = (k as f64) * (2.0 * PI / (count as f64));
                                pts.clear();
                                for s in 0..=4 {
                                    let a = a0 + span_angle * (s as f64) / 4.0;
                                    pts.push((
                                        mcx + mr * crate::math::cos(a),
                                        mcy + mr * crate::math::sin(a),
                                    ));
                                }
                                outline.add_stroke_polyline(&pts, stroke_w, false);
                            }
                        }
                    }
                    PaintMode::FillCw => outline.add_circle(mcx, mcy, mr, true),
                    PaintMode::FillCcw => outline.add_circle(mcx, mcy, mr, false),
                }
            }
            VectorCmd::RoundedRect { x, y, w, h, rx } => {
                flush(&mut cur, false, paint, &mut outline);
                let (x_f, y_f, w_f, h_f) = (f64::from(x), f64::from(y), f64::from(w), f64::from(h));
                let r_clamped = f64::from(rx).min(w_f * 0.5).min(h_f * 0.5).max(0.0);
                match paint {
                    PaintMode::FillCw | PaintMode::FillCcw => {
                        let cw = matches!(paint, PaintMode::FillCw);
                        let (x0, y1) = map(x_f, y_f);
                        let (x1, y0) = map(x_f + w_f, y_f + h_f);
                        if r_clamped > 0.0 {
                            outline.add_rounded_rect(x0, y0, x1, y1, r_clamped * scale, cw);
                        } else {
                            outline.add_rect(x0, y0, x1, y1, cw);
                        }
                    }
                    PaintMode::Stroke | PaintMode::StrokeDashed { .. } => {
                        let pts = if r_clamped > 0.0 {
                            sample_rounded_rect(x_f, y_f, w_f, h_f, r_clamped)
                        } else {
                            vec![
                                (x_f, y_f),
                                (x_f + w_f, y_f),
                                (x_f + w_f, y_f + h_f),
                                (x_f, y_f + h_f),
                            ]
                        };
                        let mapped: Vec<(f64, f64)> =
                            pts.iter().map(|&(px, py)| map(px, py)).collect();
                        if let PaintMode::StrokeDashed { dash_q, gap_q } = paint {
                            let dash = f64::from(decode_len(dash_q)) * scale;
                            let gap = f64::from(decode_len(gap_q)) * scale;
                            stroke_dashed_polyline(
                                &mapped,
                                stroke_w,
                                dash,
                                gap,
                                true,
                                &mut outline,
                            );
                        } else {
                            outline.add_stroke_polyline(&mapped, stroke_w, true);
                        }
                    }
                }
            }
            VectorCmd::Dot { cx: dcx, cy: dcy } => {
                flush(&mut cur, false, paint, &mut outline);
                let (mcx, mcy) = map(f64::from(dcx), f64::from(dcy));
                outline.add_circle(mcx, mcy, (stroke_w * 0.55).max(1.0), true);
            }
            VectorCmd::Ellipse {
                cx: ecx,
                cy: ecy,
                rx,
                ry,
            } => {
                flush(&mut cur, false, paint, &mut outline);
                let (mcx, mcy) = map(f64::from(ecx), f64::from(ecy));
                let mrx = f64::from(rx) * scale;
                let mry = f64::from(ry) * scale;
                match paint {
                    PaintMode::FillCw => outline.add_ellipse(mcx, mcy, mrx, mry, true),
                    PaintMode::FillCcw => outline.add_ellipse(mcx, mcy, mrx, mry, false),
                    PaintMode::Stroke | PaintMode::StrokeDashed { .. } => {
                        let mut pts = Vec::with_capacity(24);
                        for i in 0..24usize {
                            let a = 2.0 * PI * (i as f64) / 24.0;
                            pts.push((
                                mcx + mrx * crate::math::cos(a),
                                mcy + mry * crate::math::sin(a),
                            ));
                        }
                        if let PaintMode::StrokeDashed { dash_q, gap_q } = paint {
                            let dash = f64::from(decode_len(dash_q)) * scale;
                            let gap = f64::from(decode_len(gap_q)) * scale;
                            stroke_dashed_polyline(&pts, stroke_w, dash, gap, true, &mut outline);
                        } else {
                            outline.add_stroke_polyline(&pts, stroke_w, true);
                        }
                    }
                }
            }
        }
    }

    flush(&mut cur, false, paint, &mut outline);
    outline
}

fn sample_rounded_rect(x: f64, y: f64, w: f64, h: f64, r: f64) -> Vec<(f64, f64)> {
    let mut pts = Vec::with_capacity(20);
    let corners = [
        (x + w - r, y + r, -PI * 0.5, 0.0),
        (x + w - r, y + h - r, 0.0, PI * 0.5),
        (x + r, y + h - r, PI * 0.5, PI),
        (x + r, y + r, PI, PI * 1.5),
    ];
    for (ccx, ccy, a0, a1) in corners {
        for s in 0..=4 {
            let a = a0 + (a1 - a0) * (s as f64) / 4.0;
            pts.push((ccx + r * crate::math::cos(a), ccy + r * crate::math::sin(a)));
        }
    }
    pts
}

fn stroke_dashed_polyline(
    pts: &[(f64, f64)],
    stroke_w: f64,
    dash: f64,
    gap: f64,
    closed: bool,
    outline: &mut GlyphOutline,
) {
    if pts.len() < 2 || !dash.is_finite() || !gap.is_finite() || dash <= 0.0 || gap <= 0.0 {
        outline.add_stroke_polyline(pts, stroke_w, closed);
        return;
    }
    let seg_count = if closed { pts.len() } else { pts.len() - 1 };
    let cycle = dash + gap;
    if !cycle.is_finite() || cycle <= 0.0 {
        outline.add_stroke_polyline(pts, stroke_w, closed);
        return;
    }
    let mut dist = 0.0_f64;
    let mut emitted = 0usize;
    for i in 0..seg_count {
        let (x0, y0) = pts[i];
        let (x1, y1) = pts[(i + 1) % pts.len()];
        let seg_len = crate::math::hypot(x1 - x0, y1 - y0);
        if !seg_len.is_finite() || seg_len < 1e-6 {
            continue;
        }
        let mut t = 0.0_f64;
        while t < seg_len && emitted < MAX_DASH_SEGMENTS {
            let phase = (dist + t) % cycle;
            if !phase.is_finite() || phase < 0.0 {
                break;
            }
            let next_t = if phase < dash {
                let rem_dash = dash - phase;
                let end_t = (t + rem_dash).min(seg_len);
                let f0 = t / seg_len;
                let f1 = end_t / seg_len;
                outline.add_stroke_segment(
                    x0 + (x1 - x0) * f0,
                    y0 + (y1 - y0) * f0,
                    x0 + (x1 - x0) * f1,
                    y0 + (y1 - y0) * f1,
                    stroke_w,
                );
                emitted += 1;
                end_t
            } else {
                let rem_gap = cycle - phase;
                (t + rem_gap).min(seg_len)
            };
            if next_t <= t {
                break;
            }
            t = next_t;
        }
        dist = (dist + seg_len) % cycle;
    }
}

fn extract_attr(attrs: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let mut search_from = 0usize;
    while let Some(rel) = attrs[search_from..].find(&needle) {
        let idx = search_from + rel;
        let boundary_ok = idx == 0
            || attrs[..idx]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if boundary_ok {
            let start = idx + needle.len();
            let end = attrs[start..].find('"')?;
            return Some(attrs[start..start + end].to_owned());
        }
        search_from = idx + 1;
    }
    None
}

fn extract_f64(attrs: &str, name: &str) -> Option<f64> {
    extract_attr(attrs, name)?
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
}

fn compile_path_d(
    d: &str,
    stroke_w: f64,
    map: &dyn Fn(f64, f64) -> (f64, f64),
    outline: &mut GlyphOutline,
) {
    let tokens = tokenize_path(d);
    let mut i = 0usize;
    let mut cmd = b'M';
    let mut cx = 0.0_f64;
    let mut cy = 0.0_f64;
    let mut sx = 0.0_f64;
    let mut sy = 0.0_f64;
    let mut cur: Vec<(f64, f64)> = Vec::new();

    let flush = |pts: &mut Vec<(f64, f64)>, closed: bool, out: &mut GlyphOutline| {
        if pts.is_empty() {
            return;
        }
        let mapped: Vec<(f64, f64)> = pts.iter().map(|&(x, y)| map(x, y)).collect();
        out.add_stroke_polyline(&mapped, stroke_w, closed);
        pts.clear();
    };

    while i < tokens.len() {
        match &tokens[i] {
            PathTok::Cmd(c) => {
                cmd = *c;
                i += 1;
                if matches!(cmd, b'Z' | b'z') {
                    flush(&mut cur, true, outline);
                    cx = sx;
                    cy = sy;
                }
            }
            PathTok::Num(_) => match cmd {
                b'M' | b'm' => {
                    let Some(x) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    flush(&mut cur, false, outline);
                    if cmd == b'm' {
                        cx += x;
                        cy += y;
                        cmd = b'l';
                    } else {
                        cx = x;
                        cy = y;
                        cmd = b'L';
                    }
                    sx = cx;
                    sy = cy;
                    cur.push((cx, cy));
                }
                b'L' | b'l' => {
                    let Some(x) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    if cmd == b'l' {
                        cx += x;
                        cy += y;
                    } else {
                        cx = x;
                        cy = y;
                    }
                    cur.push((cx, cy));
                }
                b'H' | b'h' => {
                    let Some(x) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    cx = if cmd == b'h' { cx + x } else { x };
                    cur.push((cx, cy));
                }
                b'V' | b'v' => {
                    let Some(y) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    cy = if cmd == b'v' { cy + y } else { y };
                    cur.push((cx, cy));
                }
                b'Q' | b'q' => {
                    let Some(x1) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y1) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(x2) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y2) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let (ax1, ay1, ax2, ay2) = if cmd == b'q' {
                        (cx + x1, cy + y1, cx + x2, cy + y2)
                    } else {
                        (x1, y1, x2, y2)
                    };
                    sample_quad(cx, cy, ax1, ay1, ax2, ay2, 8, &mut cur);
                    cx = ax2;
                    cy = ay2;
                }
                b'C' | b'c' => {
                    let Some(x1) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y1) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(x2) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y2) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(x3) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(y3) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let (ax1, ay1, ax2, ay2, ax3, ay3) = if cmd == b'c' {
                        (cx + x1, cy + y1, cx + x2, cy + y2, cx + x3, cy + y3)
                    } else {
                        (x1, y1, x2, y2, x3, y3)
                    };
                    sample_cubic(cx, cy, ax1, ay1, ax2, ay2, ax3, ay3, 10, &mut cur);
                    cx = ax3;
                    cy = ay3;
                }
                b'A' | b'a' => {
                    let Some(rx) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(ry) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(rot) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(large) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(sweep) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(ex) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let Some(ey) = take_num(&tokens, &mut i) else {
                        break;
                    };
                    let (aex, aey) = if cmd == b'a' {
                        (cx + ex, cy + ey)
                    } else {
                        (ex, ey)
                    };
                    sample_arc(
                        cx,
                        cy,
                        rx.abs(),
                        ry.abs(),
                        rot,
                        large > 0.5,
                        sweep > 0.5,
                        aex,
                        aey,
                        &mut cur,
                    );
                    cx = aex;
                    cy = aey;
                }
                _ => {
                    i += 1;
                }
            },
        }
    }
    flush(&mut cur, false, outline);
}

#[derive(Debug, Clone)]
enum PathTok {
    Cmd(u8),
    Num(f64),
}

fn take_num(tokens: &[PathTok], i: &mut usize) -> Option<f64> {
    if let Some(PathTok::Num(v)) = tokens.get(*i) {
        *i += 1;
        Some(*v)
    } else {
        None
    }
}

fn tokenize_path(d: &str) -> Vec<PathTok> {
    let mut out = Vec::new();
    let bytes = d.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            out.push(PathTok::Cmd(b));
            i += 1;
            continue;
        }
        let start = i;
        if b == b'-' || b == b'+' {
            i += 1;
        }
        let mut seen_dot = false;
        while i < bytes.len() {
            let c = bytes[i];
            if c.is_ascii_digit() {
                i += 1;
            } else if c == b'.' && !seen_dot {
                seen_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        if i > start
            && let Ok(val) = d[start..i].parse::<f64>()
        {
            out.push(PathTok::Num(val));
        } else {
            i += 1;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn sample_quad(
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
    x2: f64,
    y2: f64,
    steps: usize,
    out: &mut Vec<(f64, f64)>,
) {
    for s in 1..=steps {
        let t = (s as f64) / (steps as f64);
        let mt = 1.0 - t;
        let x = mt * mt * x0 + 2.0 * mt * t * x1 + t * t * x2;
        let y = mt * mt * y0 + 2.0 * mt * t * y1 + t * t * y2;
        out.push((x, y));
    }
}

#[allow(clippy::too_many_arguments)]
fn sample_cubic(
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
    x2: f64,
    y2: f64,
    x3: f64,
    y3: f64,
    steps: usize,
    out: &mut Vec<(f64, f64)>,
) {
    for s in 1..=steps {
        let t = (s as f64) / (steps as f64);
        let mt = 1.0 - t;
        let x = mt * mt * mt * x0 + 3.0 * mt * mt * t * x1 + 3.0 * mt * t * t * x2 + t * t * t * x3;
        let y = mt * mt * mt * y0 + 3.0 * mt * mt * t * y1 + 3.0 * mt * t * t * y2 + t * t * t * y3;
        out.push((x, y));
    }
}

/// Converts SVG endpoint arc parametrization to polyline points (W3C SVG 1.1 F.6.5).
#[allow(clippy::too_many_arguments)]
fn sample_arc(
    x1: f64,
    y1: f64,
    mut rx: f64,
    mut ry: f64,
    x_rot_deg: f64,
    large_arc: bool,
    sweep: bool,
    x2: f64,
    y2: f64,
    out: &mut Vec<(f64, f64)>,
) {
    if (x2 - x1).abs() < 1e-6 && (y2 - y1).abs() < 1e-6 {
        return;
    }
    if rx < 1e-6 || ry < 1e-6 {
        out.push((x2, y2));
        return;
    }
    let phi = x_rot_deg * PI / 180.0;
    let cos_p = crate::math::cos(phi);
    let sin_p = crate::math::sin(phi);
    let dx2 = (x1 - x2) * 0.5;
    let dy2 = (y1 - y2) * 0.5;
    let x1p = cos_p * dx2 + sin_p * dy2;
    let y1p = -sin_p * dx2 + cos_p * dy2;

    let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
    }

    let rx2 = rx * rx;
    let ry2 = ry * ry;
    let x1p2 = x1p * x1p;
    let y1p2 = y1p * y1p;
    let num = (rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2).max(0.0);
    let den = (rx2 * y1p2 + ry2 * x1p2).max(1e-9);
    let sign = if large_arc == sweep { -1.0 } else { 1.0 };
    let coef = sign * (num / den).sqrt();
    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * (-ry * x1p / rx);
    let cx = cos_p * cxp - sin_p * cyp + (x1 + x2) * 0.5;
    let cy = sin_p * cxp + cos_p * cyp + (y1 + y2) * 0.5;

    let angle = |ux: f64, uy: f64, vx: f64, vy: f64| -> f64 {
        let dot = ux * vx + uy * vy;
        let det = ux * vy - uy * vx;
        crate::math::atan2(det, dot)
    };
    let vx1 = (x1p - cxp) / rx;
    let vy1 = (y1p - cyp) / ry;
    let vx2 = (-x1p - cxp) / rx;
    let vy2 = (-y1p - cyp) / ry;
    let theta1 = angle(1.0, 0.0, vx1, vy1);
    let mut dtheta = angle(vx1, vy1, vx2, vy2);
    if !sweep && dtheta > 0.0 {
        dtheta -= 2.0 * PI;
    } else if sweep && dtheta < 0.0 {
        dtheta += 2.0 * PI;
    }
    let steps = ((dtheta.abs() / (PI / 12.0)).ceil() as usize).clamp(4, 24);
    for s in 1..=steps {
        let t = (s as f64) / (steps as f64);
        let a = theta1 + dtheta * t;
        let ex = rx * crate::math::cos(a);
        let ey = ry * crate::math::sin(a);
        let px = cos_p * ex - sin_p * ey + cx;
        let py = sin_p * ex + cos_p * ey + cy;
        out.push((px, py));
    }
}

#[cfg(test)]
mod svg_hardening_tests {
    use super::*;

    #[test]
    fn extract_attr_respects_attribute_name_boundaries() {
        assert_eq!(
            extract_attr(r#" id="my-icon" d="M 2 2 L 22 22""#, "d").as_deref(),
            Some("M 2 2 L 22 22")
        );
        assert_eq!(
            extract_attr(r#" rx="2" cx="8" x="4" ry="3" cy="9" y="5""#, "x").as_deref(),
            Some("4")
        );
        assert_eq!(
            extract_attr(r#" rx="2" cx="8" x="4" ry="3" cy="9" y="5""#, "y").as_deref(),
            Some("5")
        );
        assert!(extract_f64(r#" cx="NaN" cy="inf""#, "cx").is_none());
        assert!(extract_f64(r#" cx="NaN" cy="inf""#, "cy").is_none());
    }

    #[test]
    fn compile_svg_handles_prefixed_id_and_non_finite_inputs() {
        let outline = compile_svg_icon(
            r#"<path id="my-path" d="M 2 2 L 22 22"/><circle cx="NaN" cy="inf" r="inf"/>"#,
            IconWidthMode::Mono,
            f64::NAN,
        );
        assert!(!outline.contours.is_empty());

        let mut dashed = GlyphOutline::empty();
        stroke_dashed_polyline(
            &[(0.0, 0.0), (1e20, 0.0)],
            100.0,
            1e-9,
            1e-9,
            false,
            &mut dashed,
        );
        assert!(dashed.contours.len() <= MAX_DASH_SEGMENTS);
    }
}
