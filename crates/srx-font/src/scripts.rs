//! Extended Latin (Latin-1 Supplement, Latin Extended-A, Sanskrit IAST),
//! full Greek alphabet, and Mathematical Operators for Sharbh Apache-2.0 Nerd Fonts.

use crate::latin::{
    FontStyle, FontWeight, GeneratedGlyph, GlyphMetricMode, TypefaceMaster, draw_ascii_with_master,
};
use crate::outline::{CAP_HEIGHT, GlyphOutline, ITALIC_SLANT_TAN, MONO_ADVANCE, X_HEIGHT};
use std::f64::consts::PI;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Acute,
    Grave,
    Circumflex,
    Tilde,
    Diaeresis,
    Ring,
    Macron,
    Breve,
    Caron,
    Cedilla,
    Ogonek,
    DotAbove,
    DotBelow,
    DoubleAcute,
    Slash,
    StrokeBar,
}

fn is_upper_latin(ch: char) -> bool {
    ch.is_ascii_uppercase()
}

fn add_mark(o: &mut GlyphOutline, mark: Mark, cx: f64, base_top: f64, w: f64) {
    let mw = w * 0.78;
    let gap = 115.0;
    let y0 = base_top + gap;
    match mark {
        Mark::Acute => {
            o.add_stroke_segment(cx - 75.0, y0, cx + 115.0, y0 + 215.0, mw);
        }
        Mark::DoubleAcute => {
            o.add_stroke_segment(cx - 140.0, y0, cx - 10.0, y0 + 215.0, mw * 0.85);
            o.add_stroke_segment(cx + 20.0, y0, cx + 150.0, y0 + 215.0, mw * 0.85);
        }
        Mark::Grave => {
            o.add_stroke_segment(cx + 75.0, y0, cx - 115.0, y0 + 215.0, mw);
        }
        Mark::Circumflex => {
            o.add_stroke_polyline_flat(
                &[
                    (cx - 160.0, y0 + 10.0),
                    (cx, y0 + 215.0),
                    (cx + 160.0, y0 + 10.0),
                ],
                mw * 0.90,
            );
        }
        Mark::Caron => {
            o.add_stroke_polyline_flat(
                &[(cx - 160.0, y0 + 205.0), (cx, y0), (cx + 160.0, y0 + 205.0)],
                mw * 0.90,
            );
        }
        Mark::Tilde => {
            o.add_cubic_ribbon_flat(
                (cx - 190.0, y0 + 55.0),
                (cx - 75.0, y0 + 175.0),
                (cx + 75.0, y0 + 10.0),
                (cx + 190.0, y0 + 130.0),
                mw * 0.86,
                14,
            );
        }
        Mark::Diaeresis => {
            let r = (w * 0.56).max(52.0);
            o.add_circle(cx - 135.0, y0 + 85.0, r, true);
            o.add_circle(cx + 135.0, y0 + 85.0, r, true);
        }
        Mark::Ring => {
            o.add_ring(cx, y0 + 120.0, 128.0, (128.0 - mw * 0.65).max(40.0));
        }
        Mark::Macron => {
            o.add_stroke_segment(cx - 190.0, y0 + 75.0, cx + 190.0, y0 + 75.0, mw * 0.85);
        }
        Mark::Breve => {
            o.add_stroke_arc_flat(
                cx,
                y0 + 195.0,
                155.0,
                155.0,
                PI * 1.15,
                PI * 1.85,
                mw * 0.85,
                14,
            );
        }
        Mark::DotAbove => {
            o.add_circle(cx, y0 + 80.0, (w * 0.58).max(56.0), true);
        }
        Mark::DotBelow => {
            o.add_circle(cx, -185.0, (w * 0.58).max(56.0), true);
        }
        Mark::Cedilla => {
            o.add_stroke_polyline_flat(
                &[
                    (cx, -10.0),
                    (cx - 45.0, -135.0),
                    (cx + 75.0, -175.0),
                    (cx + 55.0, -295.0),
                    (cx - 75.0, -310.0),
                ],
                mw * 0.80,
            );
        }
        Mark::Ogonek => {
            o.add_stroke_polyline_flat(
                &[
                    (cx + 95.0, 5.0),
                    (cx + 20.0, -165.0),
                    (cx + 105.0, -275.0),
                    (cx + 215.0, -230.0),
                ],
                mw * 0.78,
            );
        }
        Mark::Slash => {
            let b = o.bbox();
            let cx = (f64::from(b.x_min) + f64::from(b.x_max)) * 0.5;
            let cy = (f64::from(b.y_min) + f64::from(b.y_max)) * 0.46;
            o.add_stroke_segment(cx - 170.0, cy - 115.0, cx + 170.0, cy + 115.0, mw * 0.82);
        }
        Mark::StrokeBar => {
            let b = o.bbox();
            let mid_y = (f64::from(b.y_min) + f64::from(b.y_max)) * 0.52;
            o.add_stroke_segment(
                f64::from(b.x_min) - 55.0,
                mid_y,
                f64::from(b.x_max) + 55.0,
                mid_y,
                mw * 0.88,
            );
        }
    }
}

fn compose_accented(base: char, marks: &[Mark], master: TypefaceMaster) -> (u16, GlyphOutline) {
    let v = master.v_stem;
    let h = master.h_bar;
    let xh = master.xh;
    let desc = master.desc;
    // Use dotless 'i'/'j' base with cursive exit hook on italic 'i'.
    let (adv, mut o) = if base == 'i' {
        let w = if master.mono { MONO_ADVANCE } else { 480u16 };
        let sx = f64::from(w) * 0.5;
        let mut out = GlyphOutline::empty();
        if master.cursive {
            out.add_vstem(sx, 120.0, xh, v * 0.92);
            if master.mono {
                out.add_hbar(f64::from(w) * 0.28, sx + v * 0.4, xh - h * 0.45, h * 0.86);
            }
            out.add_stroke_arc_flat(sx + 115.0, 120.0, 115.0, 105.0, PI, PI * 1.72, v * 0.86, 10);
        } else {
            out.add_vstem(sx, 0.0, xh, v * 0.92);
            if master.mono {
                out.add_hbar(f64::from(w) * 0.28, sx + v * 0.4, xh - h * 0.45, h * 0.86);
                out.add_hbar(f64::from(w) * 0.26, f64::from(w) * 0.74, h * 0.45, h * 0.86);
            }
        }
        (w, out)
    } else if base == 'j' {
        let w = if master.mono { MONO_ADVANCE } else { 480u16 };
        let sx = if master.mono {
            f64::from(w) * 0.58
        } else {
            f64::from(w) * 0.56
        };
        let mut out = GlyphOutline::empty();
        out.add_vstem(sx, desc * 0.35, xh, v * 0.92);
        if master.mono {
            out.add_hbar(f64::from(w) * 0.32, sx + v * 0.4, xh - h * 0.45, h * 0.86);
        }
        out.add_stroke_arc_flat(
            sx - 180.0,
            desc * 0.35,
            180.0,
            desc.abs() * 0.50,
            PI,
            2.0 * PI,
            v * 0.86,
            12,
        );
        (w, out)
    } else {
        draw_ascii_with_master(base, master)
    };
    let b = o.bbox();
    let top = if is_upper_latin(base) {
        f64::from(CAP_HEIGHT)
    } else if matches!(base, 'd' | 'l' | 't') {
        f64::from(b.y_max).min(f64::from(CAP_HEIGHT))
    } else {
        f64::from(X_HEIGHT)
    };
    let cx = if b.x_max > b.x_min {
        (f64::from(b.x_min) + f64::from(b.x_max)) * 0.5
    } else {
        f64::from(adv) * 0.5
    };
    let s = v.min(188.0);
    for &m in marks {
        // Clamp uppercase top mark anchor so Bold accents stay <= ASCENDER - 20 (1880).
        let anchor_top = if is_upper_latin(base) {
            top.min(1445.0)
        } else {
            top
        };
        add_mark(&mut o, m, cx, anchor_top, s);
    }
    (adv, o)
}

fn finalize_glyph(
    cp: u32,
    name: &str,
    raw_adv: u16,
    o: GlyphOutline,
    style: FontStyle,
    metric_mode: GlyphMetricMode,
) -> GeneratedGlyph {
    finalize_glyph_inner(cp, name, raw_adv, o, style, metric_mode, true)
}

fn finalize_glyph_inner(
    cp: u32,
    name: &str,
    raw_adv: u16,
    mut o: GlyphOutline,
    style: FontStyle,
    metric_mode: GlyphMetricMode,
    allow_fit_scale: bool,
) -> GeneratedGlyph {
    let italic_pivot = f64::from(X_HEIGHT) * 0.35;
    if style.is_italic() {
        o.shear_italic(ITALIC_SLANT_TAN, italic_pivot);
    }
    let advance = match metric_mode {
        GlyphMetricMode::Mono => {
            if allow_fit_scale {
                let b = o.bbox();
                let bw = f64::from(b.x_max) - f64::from(b.x_min);
                if bw > f64::from(MONO_ADVANCE) - 100.0 {
                    let s = (f64::from(MONO_ADVANCE) - 120.0) / bw;
                    o.scale_and_translate(s, 1.0, 0.0, 0.0);
                }
            }
            o.center_in_advance(MONO_ADVANCE);
            MONO_ADVANCE
        }
        GlyphMetricMode::Proportional => raw_adv,
    };
    GeneratedGlyph {
        name: name.to_owned(),
        codepoints: vec![cp],
        advance,
        outline: o,
    }
}

/// Draws Latin-1 punctuation/currency/ligature glyphs and Euro `€`.
fn draw_latin_special(cp: u32, master: TypefaceMaster) -> (u16, GlyphOutline) {
    let s = master.diag_stem;
    let v = master.v_stem;
    let h = master.h_bar;
    let cap = f64::from(CAP_HEIGHT);
    let xh = f64::from(X_HEIGHT);
    let desc = -380.0;
    let prop_master = TypefaceMaster {
        mono: false,
        ..master
    };
    let mut o = GlyphOutline::empty();

    let adv: f64 = match cp {
        0x00A1 => {
            // Inverted exclamation ¡
            o.add_circle(300.0, xh + 150.0, s * 0.56, true);
            o.add_vstem(300.0, desc * 0.65, xh - 60.0, v * 0.90);
            600.0
        }
        0x00A2 => {
            // Cent ¢
            o.add_stroke_arc_flat(
                510.0,
                xh * 0.5,
                320.0,
                xh * 0.42,
                0.68,
                2.0 * PI - 0.68,
                v * 0.88,
                20,
            );
            o.add_vstem(510.0, -160.0, xh + 160.0, v * 0.74);
            1020.0
        }
        0x00A3 => {
            // Pound £
            o.add_stroke_arc_flat(
                580.0,
                cap * 0.74,
                290.0,
                cap * 0.25,
                0.25,
                PI * 1.12,
                v * 0.90,
                16,
            );
            o.add_stroke_polyline_flat(
                &[
                    (320.0, cap * 0.68),
                    (320.0, 80.0),
                    (220.0, 0.0),
                    (880.0, 0.0),
                ],
                v * 0.90,
            );
            o.add_hbar(190.0, 740.0, cap * 0.46, h * 0.84);
            1080.0
        }
        0x00A4 => {
            // Currency ¤
            o.add_squircle_ring(540.0, cap * 0.46, 300.0, 300.0, v * 0.84, h * 0.80, 0.22);
            for (sx, sy) in [(-1.0, -1.0), (1.0, -1.0), (1.0, 1.0), (-1.0, 1.0)] {
                o.add_stroke_segment(
                    540.0 + sx * 210.0,
                    cap * 0.46 + sy * 210.0,
                    540.0 + sx * 390.0,
                    cap * 0.46 + sy * 390.0,
                    s * 0.82,
                );
            }
            1080.0
        }
        0x00A5 => {
            // Yen ¥
            o.add_stroke_polyline_flat(
                &[(200.0, cap), (540.0, cap * 0.48), (880.0, cap)],
                s * 0.92,
            );
            o.add_vstem(540.0, 0.0, cap * 0.48, v * 0.92);
            o.add_hbar(220.0, 860.0, cap * 0.44, h * 0.80);
            o.add_hbar(220.0, 860.0, cap * 0.24, h * 0.80);
            1080.0
        }
        0x00A6 => {
            // Broken bar ¦
            o.add_vstem(360.0, desc * 0.5, cap * 0.36, v * 0.84);
            o.add_vstem(360.0, cap * 0.58, cap + 80.0, v * 0.84);
            720.0
        }
        0x00A8 => {
            add_mark(&mut o, Mark::Diaeresis, 420.0, xh, s);
            840.0
        }
        0x00A9 => {
            // Copyright ©
            o.add_ring(600.0, cap * 0.5, 535.0, (535.0 - s * 0.60).max(220.0));
            o.add_stroke_arc_flat(
                620.0,
                cap * 0.5,
                245.0,
                275.0,
                0.65,
                2.0 * PI - 0.65,
                s * 0.60,
                16,
            );
            f64::from(MONO_ADVANCE)
        }
        0x00AA => {
            // Feminine ordinal ª
            o.add_squircle_ring(420.0, cap * 0.78, 175.0, 175.0, v * 0.60, h * 0.56, 0.26);
            o.add_vstem(595.0, cap * 0.58, cap * 0.96, v * 0.60);
            o.add_hbar(230.0, 620.0, cap * 0.45, h * 0.62);
            850.0
        }
        0x00AB => {
            // «
            o.add_stroke_polyline_flat(
                &[(480.0, xh * 0.82), (220.0, xh * 0.48), (480.0, xh * 0.14)],
                s * 0.82,
            );
            o.add_stroke_polyline_flat(
                &[(790.0, xh * 0.82), (530.0, xh * 0.48), (790.0, xh * 0.14)],
                s * 0.82,
            );
            1020.0
        }
        0x00AC => {
            // Not sign ¬
            o.add_stroke_polyline_flat(
                &[(180.0, xh * 0.58), (860.0, xh * 0.58), (860.0, xh * 0.22)],
                s * 0.88,
            );
            1040.0
        }
        0x00AE => {
            // Registered ®
            o.add_ring(600.0, cap * 0.5, 535.0, (535.0 - s * 0.60).max(220.0));
            o.add_vstem(420.0, cap * 0.22, cap * 0.78, v * 0.56);
            o.add_stroke_polyline_flat(
                &[
                    (420.0, cap * 0.78),
                    (670.0, cap * 0.78),
                    (760.0, cap * 0.64),
                    (670.0, cap * 0.50),
                    (420.0, cap * 0.50),
                ],
                s * 0.56,
            );
            o.add_stroke_segment(620.0, cap * 0.50, 790.0, cap * 0.22, s * 0.56);
            f64::from(MONO_ADVANCE)
        }
        0x00AF => {
            add_mark(&mut o, Mark::Macron, 420.0, xh, s);
            840.0
        }
        0x00B2 => {
            let (_, mut g) = draw_ascii_with_master('2', prop_master);
            g.scale_and_translate(0.58, 0.58, 120.0, cap * 0.44);
            o = g;
            760.0
        }
        0x00B3 => {
            let (_, mut g) = draw_ascii_with_master('3', prop_master);
            g.scale_and_translate(0.58, 0.58, 120.0, cap * 0.44);
            o = g;
            760.0
        }
        0x00B4 => {
            add_mark(&mut o, Mark::Acute, 400.0, xh, s);
            800.0
        }
        0x00B5 => {
            // Micro µ
            o.add_vstem(220.0, desc * 0.85, xh, v * 0.90);
            o.add_stroke_arc_flat(
                490.0,
                xh * 0.34,
                270.0,
                xh * 0.34,
                PI,
                2.0 * PI,
                v * 0.88,
                14,
            );
            o.add_vstem(760.0, 0.0, xh, v * 0.90);
            980.0
        }
        0x00B6 => {
            // Pilcrow ¶
            o.add_vstem(540.0, desc * 0.45, cap, v * 0.80);
            o.add_vstem(760.0, desc * 0.45, cap, v * 0.80);
            o.add_hbar(420.0, 880.0, cap - h * 0.40, h * 0.80);
            o.add_stroke_arc_flat(
                420.0,
                cap * 0.72,
                260.0,
                cap * 0.28 - h * 0.40,
                PI * 0.5,
                PI * 1.5,
                v * 0.80,
                16,
            );
            o.add_hbar(420.0, 540.0, cap * 0.44, h * 0.80);
            1060.0
        }
        0x00B8 => {
            add_mark(&mut o, Mark::Cedilla, 400.0, xh, s);
            800.0
        }
        0x00B9 => {
            let (_, mut g) = draw_ascii_with_master('1', prop_master);
            g.scale_and_translate(0.58, 0.58, 120.0, cap * 0.44);
            o = g;
            720.0
        }
        0x00BA => {
            // Masculine ordinal º
            o.add_squircle_ring(420.0, cap * 0.76, 185.0, 185.0, v * 0.60, h * 0.56, 0.26);
            o.add_hbar(220.0, 620.0, cap * 0.45, h * 0.62);
            840.0
        }
        0x00BB => {
            // »
            o.add_stroke_polyline_flat(
                &[(230.0, xh * 0.82), (490.0, xh * 0.48), (230.0, xh * 0.14)],
                s * 0.82,
            );
            o.add_stroke_polyline_flat(
                &[(540.0, xh * 0.82), (800.0, xh * 0.48), (540.0, xh * 0.14)],
                s * 0.82,
            );
            1020.0
        }
        0x00BC..=0x00BE => {
            let (num, den) = match cp {
                0x00BC => ('1', '4'),
                0x00BD => ('1', '2'),
                _ => ('3', '4'),
            };
            let (_, mut gn) = draw_ascii_with_master(num, prop_master);
            gn.scale_and_translate(0.50, 0.50, 40.0, cap * 0.48);
            o.merge(gn);
            o.add_stroke_segment(240.0, 0.0, 860.0, cap, s * 0.72);
            let (_, mut gd) = draw_ascii_with_master(den, prop_master);
            gd.scale_and_translate(0.50, 0.50, 560.0, 0.0);
            o.merge(gd);
            1160.0
        }
        0x00BF => {
            // Inverted question ¿
            o.add_circle(520.0, xh + 150.0, s * 0.56, true);
            o.add_vstem(520.0, xh * 0.52, xh - 30.0, v * 0.86);
            o.add_stroke_arc_flat(
                500.0,
                xh * 0.22,
                270.0,
                320.0,
                PI * 0.65,
                PI * 2.1,
                v * 0.86,
                18,
            );
            1040.0
        }
        0x00C6 => {
            // Æ
            let lig_master = if master.mono {
                TypefaceMaster {
                    v_stem: master.v_stem * 0.84,
                    h_bar: master.h_bar * 0.84,
                    diag_stem: master.diag_stem * 0.84,
                    mono: false,
                    ..master
                }
            } else {
                prop_master
            };
            let (_, mut a) = draw_ascii_with_master('A', lig_master);
            let (_, mut e) = draw_ascii_with_master('E', lig_master);
            if master.mono {
                a.scale_and_translate(0.54, 1.0, 20.0, 0.0);
                e.scale_and_translate(0.54, 1.0, 560.0, 0.0);
                o.merge(a);
                o.merge(e);
                f64::from(MONO_ADVANCE)
            } else {
                a.scale_and_translate(0.76, 1.0, 0.0, 0.0);
                e.scale_and_translate(0.76, 1.0, 740.0, 0.0);
                o.merge(a);
                o.merge(e);
                1540.0
            }
        }
        0x00E6 => {
            // æ
            let lig_master = if master.mono {
                TypefaceMaster {
                    v_stem: master.v_stem * 0.84,
                    h_bar: master.h_bar * 0.84,
                    diag_stem: master.diag_stem * 0.84,
                    mono: false,
                    ..master
                }
            } else {
                prop_master
            };
            let (_, mut a) = draw_ascii_with_master('a', lig_master);
            let (_, mut e) = draw_ascii_with_master('e', lig_master);
            if master.mono {
                a.scale_and_translate(0.55, 1.0, 20.0, 0.0);
                e.scale_and_translate(0.55, 1.0, 520.0, 0.0);
                o.merge(a);
                o.merge(e);
                f64::from(MONO_ADVANCE)
            } else {
                a.scale_and_translate(0.74, 1.0, 0.0, 0.0);
                e.scale_and_translate(0.74, 1.0, 660.0, 0.0);
                o.merge(a);
                o.merge(e);
                1420.0
            }
        }
        0x0152 => {
            // Œ
            let lig_master = if master.mono {
                TypefaceMaster {
                    v_stem: master.v_stem * 0.84,
                    h_bar: master.h_bar * 0.84,
                    diag_stem: master.diag_stem * 0.84,
                    mono: false,
                    ..master
                }
            } else {
                prop_master
            };
            let (_, mut o1) = draw_ascii_with_master('O', lig_master);
            let (_, mut e) = draw_ascii_with_master('E', lig_master);
            if master.mono {
                o1.scale_and_translate(0.54, 1.0, 20.0, 0.0);
                e.scale_and_translate(0.54, 1.0, 560.0, 0.0);
                o.merge(o1);
                o.merge(e);
                f64::from(MONO_ADVANCE)
            } else {
                o1.scale_and_translate(0.76, 1.0, 0.0, 0.0);
                e.scale_and_translate(0.76, 1.0, 790.0, 0.0);
                o.merge(o1);
                o.merge(e);
                1600.0
            }
        }
        0x0153 => {
            // œ
            let lig_master = if master.mono {
                TypefaceMaster {
                    v_stem: master.v_stem * 0.84,
                    h_bar: master.h_bar * 0.84,
                    diag_stem: master.diag_stem * 0.84,
                    mono: false,
                    ..master
                }
            } else {
                prop_master
            };
            let (_, mut o1) = draw_ascii_with_master('o', lig_master);
            let (_, mut e) = draw_ascii_with_master('e', lig_master);
            if master.mono {
                o1.scale_and_translate(0.55, 1.0, 20.0, 0.0);
                e.scale_and_translate(0.55, 1.0, 520.0, 0.0);
                o.merge(o1);
                o.merge(e);
                f64::from(MONO_ADVANCE)
            } else {
                o1.scale_and_translate(0.74, 1.0, 0.0, 0.0);
                e.scale_and_translate(0.74, 1.0, 700.0, 0.0);
                o.merge(o1);
                o.merge(e);
                1460.0
            }
        }
        0x00DE => {
            // Þ: flat-capped stem and bowl for clean ÝÞß spacing
            let mid_lo = cap * 0.30;
            let mid_hi = cap * 0.80;
            o.add_vstem(220.0, 0.0, cap, v * 0.92);
            o.add_hbar(220.0 - v * 0.46, 620.0, mid_hi, h * 0.90);
            o.add_hbar(220.0 - v * 0.46, 620.0, mid_lo, h * 0.90);
            o.add_stroke_arc_flat(
                620.0,
                (mid_hi + mid_lo) * 0.5,
                250.0,
                (mid_hi - mid_lo) * 0.5,
                -PI * 0.5,
                PI * 0.5,
                v * 0.86,
                16,
            );
            1120.0
        }
        0x00FE => {
            // þ: flat-capped stem and bowl for clean ÝÞß spacing
            o.add_vstem(220.0, desc, cap, v * 0.92);
            o.add_hbar(220.0 - v * 0.46, 530.0, xh - h * 0.42, h * 0.86);
            o.add_hbar(220.0 - v * 0.46, 530.0, h * 0.42, h * 0.86);
            o.add_stroke_arc_flat(
                530.0,
                xh * 0.5,
                300.0,
                xh * 0.5 - h * 0.42,
                -PI * 0.5,
                PI * 0.5,
                v * 0.86,
                16,
            );
            1080.0
        }
        0x00DF => {
            // ß: flat-capped stem and dual bowls for clean ÝÞß spacing
            o.add_vstem(220.0, 0.0, cap * 0.78, v * 0.92);
            o.add_stroke_arc_flat(460.0, cap * 0.76, 240.0, cap * 0.22, 0.0, PI, v * 0.86, 14);
            o.add_stroke_arc_flat(
                520.0,
                cap * 0.28,
                310.0,
                cap * 0.28,
                -PI * 0.65,
                PI * 0.55,
                v * 0.88,
                18,
            );
            1080.0
        }
        0x00D0 => {
            // Ð
            let (adv, g) = draw_ascii_with_master('D', master);
            o = g;
            o.add_hbar(90.0, 540.0, cap * 0.52, h * 0.84);
            f64::from(adv)
        }
        0x00F0 => {
            // ð
            o.add_squircle_ring(520.0, xh * 0.48, 340.0, 340.0, v * 0.88, h * 0.82, 0.26);
            o.add_stroke_polyline_flat(
                &[(820.0, xh * 0.60), (690.0, cap * 0.78), (390.0, cap * 0.96)],
                s * 0.86,
            );
            o.add_stroke_segment(360.0, cap * 0.72, 740.0, cap * 0.98, s * 0.72);
            1040.0
        }
        0x0131 => {
            // Dotless ı matching compose_accented and Latin 'i'
            let w = if master.mono {
                f64::from(MONO_ADVANCE)
            } else {
                480.0
            };
            let sx = w * 0.5;
            if master.cursive {
                o.add_vstem(sx, 120.0, xh, v * 0.92);
                if master.mono {
                    o.add_hbar(w * 0.28, sx + v * 0.4, xh - h * 0.45, h * 0.86);
                }
                o.add_stroke_arc_flat(sx + 115.0, 120.0, 115.0, 105.0, PI, PI * 1.72, v * 0.86, 10);
            } else {
                o.add_vstem(sx, 0.0, xh, v * 0.92);
                if master.mono {
                    o.add_hbar(w * 0.28, sx + v * 0.4, xh - h * 0.45, h * 0.86);
                    o.add_hbar(w * 0.26, w * 0.74, h * 0.45, h * 0.86);
                }
            }
            w
        }
        0x20AC => {
            // Euro €
            o.add_stroke_arc_flat(
                660.0,
                cap * 0.5,
                420.0,
                cap * 0.49,
                0.62,
                2.0 * PI - 0.62,
                v * 0.92,
                22,
            );
            o.add_hbar(120.0, 820.0, cap * 0.62, h * 0.82);
            o.add_hbar(120.0, 760.0, cap * 0.38, h * 0.82);
            1160.0
        }
        _ => f64::from(draw_ascii_with_master('?', master).0),
    };
    (adv.round() as u16, o)
}

/// Draws full Greek alphabet (`U+0391..=U+03C9`, excluding the 5 already in `latin.rs`).
fn draw_greek(cp: u32, master: TypefaceMaster) -> (u16, GlyphOutline) {
    let s = master.diag_stem;
    let v = master.v_stem;
    let h = master.h_bar;
    let cap = f64::from(CAP_HEIGHT);
    let xh = f64::from(X_HEIGHT);
    let desc = -380.0;
    let mut o = GlyphOutline::empty();

    let (adv, outline) = match cp {
        0x0391 => draw_ascii_with_master('A', master),
        0x0392 => draw_ascii_with_master('B', master),
        0x0393 => {
            // Γ
            o.add_vstem(200.0, 0.0, cap, v * 0.96);
            o.add_hbar(200.0 - v * 0.48, 880.0, cap - h * 0.48, h * 0.96);
            (1020, o)
        }
        0x0395 => draw_ascii_with_master('E', master),
        0x0396 => draw_ascii_with_master('Z', master),
        0x0397 => draw_ascii_with_master('H', master),
        0x0398 => {
            // Θ
            o.add_squircle_ring(
                600.0,
                cap * 0.5,
                490.0,
                cap * 0.50 + 22.0,
                v * 0.94,
                h * 0.90,
                0.28,
            );
            o.add_hbar(310.0, 890.0, cap * 0.5, h * 0.88);
            (MONO_ADVANCE, o)
        }
        0x0399 => draw_ascii_with_master('I', master),
        0x039A => draw_ascii_with_master('K', master),
        0x039B => {
            // Λ
            o.add_stroke_polyline_flat(
                &[(140.0, 0.0), (600.0, cap - h * 0.06), (1060.0, 0.0)],
                s * 0.94,
            );
            (MONO_ADVANCE, o)
        }
        0x039C => draw_ascii_with_master('M', master),
        0x039D => draw_ascii_with_master('N', master),
        0x039E => {
            // Ξ
            o.add_hbar(180.0, 940.0, cap - h * 0.48, h * 0.96);
            o.add_hbar(260.0, 860.0, cap * 0.5, h * 0.92);
            o.add_hbar(180.0, 940.0, h * 0.48, h * 0.96);
            (1120, o)
        }
        0x039F => draw_ascii_with_master('O', master),
        0x03A0 => {
            // Π
            o.add_vstem(200.0, 0.0, cap, v * 0.96);
            o.add_vstem(920.0, 0.0, cap, v * 0.96);
            o.add_hbar(160.0, 960.0, cap - h * 0.48, h * 0.96);
            (1120, o)
        }
        0x03A1 => draw_ascii_with_master('P', master),
        0x03A3 => {
            // Σ
            o.add_stroke_polyline_flat(
                &[
                    (960.0, cap - h * 0.48),
                    (180.0, cap - h * 0.48),
                    (620.0, cap * 0.5),
                    (180.0, h * 0.48),
                    (960.0, h * 0.48),
                ],
                s * 0.94,
            );
            (1120, o)
        }
        0x03A4 => draw_ascii_with_master('T', master),
        0x03A5 => draw_ascii_with_master('Y', master),
        0x03A7 => draw_ascii_with_master('X', master),
        0x03A9 => {
            // Ω
            o.add_stroke_arc_flat(
                600.0,
                cap * 0.56,
                420.0,
                cap * 0.44,
                -PI * 0.30,
                PI * 1.30,
                v * 0.92,
                22,
            );
            o.add_hbar(150.0, 440.0, h * 0.48, h * 0.94);
            o.add_hbar(760.0, 1050.0, h * 0.48, h * 0.94);
            o.add_stroke_segment(440.0, h * 0.48, 355.0, cap * 0.21, s * 0.90);
            o.add_stroke_segment(760.0, h * 0.48, 845.0, cap * 0.21, s * 0.90);
            (MONO_ADVANCE, o)
        }
        // Lowercase Greek
        0x03B1 => {
            // α
            o.add_squircle_ring(470.0, xh * 0.48, 300.0, 300.0, s * 0.85, s * 0.80, 0.26);
            o.add_cubic_ribbon_flat(
                (890.0, xh * 0.90),
                (790.0, xh * 0.42),
                (690.0, 40.0),
                (885.0, 0.0),
                s * 0.86,
                12,
            );
            (1080, o)
        }
        0x03B2 => {
            // β
            o.add_vstem(220.0, desc, cap * 0.78, s * 0.94);
            o.add_stroke_arc_flat(
                460.0,
                cap * 0.72,
                240.0,
                cap * 0.24,
                -PI * 0.5,
                PI,
                s * 0.86,
                16,
            );
            o.add_stroke_arc_flat(
                510.0,
                cap * 0.24,
                290.0,
                cap * 0.24,
                -PI * 0.65,
                PI * 0.5,
                s * 0.88,
                16,
            );
            (1000, o)
        }
        0x03B3 => {
            // γ
            o.add_stroke_polyline_flat(&[(140.0, xh), (520.0, 20.0), (900.0, xh)], s * 0.90);
            o.add_vstem(520.0, desc * 0.90, 20.0, s * 0.90);
            (1040, o)
        }
        0x03B4 => {
            // δ
            o.add_squircle_ring(500.0, xh * 0.46, 320.0, 320.0, s * 0.86, s * 0.80, 0.26);
            o.add_cubic_ribbon_flat(
                (660.0, xh * 0.76),
                (440.0, xh * 0.92),
                (280.0, cap * 0.95),
                (760.0, cap * 0.96),
                s * 0.82,
                12,
            );
            (1000, o)
        }
        0x03B5 => {
            // ε
            o.add_stroke_arc_flat(
                520.0,
                xh * 0.72,
                280.0,
                xh * 0.25,
                0.35,
                PI * 1.48,
                s * 0.86,
                16,
            );
            o.add_stroke_arc_flat(
                520.0,
                xh * 0.24,
                300.0,
                xh * 0.24,
                PI * 0.52,
                PI * 1.85,
                s * 0.86,
                16,
            );
            (980, o)
        }
        0x03B6 => {
            // ζ
            o.add_hbar(220.0, 780.0, cap * 0.92, s * 0.82);
            o.add_cubic_chain_flat(
                &[
                    (
                        (720.0, cap * 0.92),
                        (440.0, xh * 0.72),
                        (240.0, xh * 0.48),
                        (300.0, 40.0),
                    ),
                    (
                        (300.0, 40.0),
                        (340.0, -40.0),
                        (700.0, -40.0),
                        (700.0, desc * 0.88),
                    ),
                ],
                s * 0.84,
                12,
            );
            (980, o)
        }
        0x03B7 => {
            // η
            o.add_vstem(220.0, 0.0, xh, s * 0.92);
            o.add_stroke_arc_flat(510.0, xh * 0.65, 290.0, xh * 0.32, 0.0, PI, s * 0.88, 14);
            o.add_vstem(800.0, desc, xh * 0.65, s * 0.92);
            (1020, o)
        }
        0x03B8 => {
            // θ: wider cap-height vertical squircle oval matched to ο and σ
            o.add_squircle_ring(
                540.0,
                cap * 0.50,
                375.0,
                cap * 0.50 + 22.0,
                s * 0.88,
                s * 0.78,
                0.28,
            );
            o.add_hbar(205.0, 875.0, cap * 0.50, s * 0.76);
            (1080, o)
        }
        0x03B9 => {
            // ι
            o.add_vstem(300.0, 120.0, xh, s * 0.90);
            o.add_cubic_ribbon_flat(
                (300.0, 125.0),
                (300.0, 20.0),
                (350.0, 0.0),
                (435.0, 10.0),
                s * 0.86,
                10,
            );
            (600, o)
        }
        0x03BA => {
            // κ
            o.add_vstem(220.0, 0.0, xh, s * 0.92);
            o.add_stroke_segment(800.0, xh, 240.0, xh * 0.45, s * 0.88);
            o.add_stroke_segment(420.0, xh * 0.62, 820.0, 0.0, s * 0.88);
            (980, o)
        }
        0x03BC => draw_latin_special(0x00B5, master),
        0x03BD => {
            // ν
            o.add_stroke_polyline_flat(&[(180.0, xh), (500.0, 20.0), (800.0, xh)], s * 0.90);
            (980, o)
        }
        0x03BE => {
            // ξ
            o.add_hbar(240.0, 740.0, cap * 0.92, s * 0.80);
            o.add_stroke_arc_flat(
                460.0,
                xh * 0.72,
                220.0,
                210.0,
                PI * 0.4,
                PI * 1.6,
                s * 0.78,
                14,
            );
            o.add_stroke_arc_flat(
                480.0,
                xh * 0.25,
                250.0,
                230.0,
                PI * 0.45,
                PI * 1.65,
                s * 0.78,
                14,
            );
            o.add_stroke_segment(620.0, -40.0, 520.0, desc * 0.92, s * 0.78);
            (960, o)
        }
        0x03BF => draw_ascii_with_master('o', master),
        0x03C0 => {
            // π
            o.add_hbar(120.0, 920.0, xh * 0.92, s * 0.90);
            o.add_vstem(320.0, 0.0, xh * 0.92, s * 0.90);
            o.add_vstem(720.0, 0.0, xh * 0.92, s * 0.90);
            (1040, o)
        }
        0x03C1 => {
            // ρ
            o.add_squircle_ring(530.0, xh * 0.50, 310.0, 310.0, s * 0.86, s * 0.80, 0.26);
            o.add_vstem(220.0, desc, xh * 0.50, s * 0.90);
            (1000, o)
        }
        0x03C2 => {
            // ς final sigma
            o.add_stroke_arc_flat(
                520.0,
                xh * 0.54,
                300.0,
                xh * 0.42,
                0.50,
                PI * 1.65,
                s * 0.86,
                18,
            );
            o.add_stroke_segment(620.0, 40.0, 560.0, desc * 0.86, s * 0.82);
            (980, o)
        }
        0x03C3 => {
            // σ
            o.add_squircle_ring(490.0, xh * 0.48, 320.0, 320.0, s * 0.86, s * 0.80, 0.26);
            o.add_hbar(490.0, 920.0, xh * 0.88, s * 0.84);
            (1020, o)
        }
        0x03C4 => {
            // τ
            o.add_hbar(160.0, 840.0, xh * 0.92, s * 0.90);
            o.add_vstem(500.0, 0.0, xh * 0.92, s * 0.90);
            (960, o)
        }
        0x03C5 => {
            // υ
            o.add_vstem(220.0, xh * 0.36, xh, s * 0.90);
            o.add_stroke_arc_flat(
                500.0,
                xh * 0.36,
                280.0,
                xh * 0.34,
                PI,
                PI * 2.0,
                s * 0.90,
                16,
            );
            o.add_vstem(780.0, xh * 0.36, xh, s * 0.90);
            (1000, o)
        }
        0x03C6 => {
            // φ
            o.add_squircle_ring(540.0, xh * 0.50, 320.0, 320.0, s * 0.86, s * 0.80, 0.26);
            o.add_vstem(540.0, desc, xh + 120.0, s * 0.86);
            (1080, o)
        }
        0x03C7 => {
            // χ
            o.add_stroke_segment(180.0, xh, 820.0, desc * 0.90, s * 0.88);
            o.add_stroke_segment(820.0, xh, 180.0, desc * 0.90, s * 0.88);
            (1000, o)
        }
        0x03C9 => {
            // ω
            o.add_stroke_arc_flat(
                360.0,
                xh * 0.44,
                210.0,
                xh * 0.42,
                PI * 0.65,
                PI * 2.0,
                s * 0.84,
                14,
            );
            o.add_stroke_arc_flat(
                760.0,
                xh * 0.44,
                210.0,
                xh * 0.42,
                PI,
                PI * 2.35,
                s * 0.84,
                14,
            );
            (1120, o)
        }
        _ => draw_ascii_with_master('?', master),
    };
    (adv, outline)
}

/// Draws core mathematical & formal-proof operators (`U+2200..=U+22FF`, skipping the 5 in `latin.rs`).
fn draw_math_op(cp: u32, weight: FontWeight) -> (u16, GlyphOutline) {
    let s = weight.stroke() * 0.86;
    let cap = f64::from(CAP_HEIGHT);
    let mid = cap * 0.48;
    let mut o = GlyphOutline::empty();

    match cp {
        0x2200 => {
            // ∀
            o.add_stroke_polyline_flat(
                &[(180.0, cap * 0.95), (600.0, 20.0), (1020.0, cap * 0.95)],
                s,
            );
            o.add_stroke_segment(360.0, cap * 0.56, 840.0, cap * 0.56, s);
        }
        0x2202 => {
            // ∂
            o.add_stroke_arc_flat(560.0, cap * 0.62, 300.0, cap * 0.34, 0.0, PI * 1.15, s, 16);
            o.add_squircle_ring(540.0, cap * 0.28, 280.0, 280.0, s * 0.85, s * 0.80, 0.22);
            o.add_stroke_segment(840.0, cap * 0.62, 820.0, cap * 0.28, s);
        }
        0x2203 => {
            // ∃
            o.add_stroke_polyline_flat(
                &[
                    (260.0, cap * 0.92),
                    (900.0, cap * 0.92),
                    (900.0, 40.0),
                    (260.0, 40.0),
                ],
                s,
            );
            o.add_stroke_segment(320.0, mid, 900.0, mid, s);
        }
        0x2205 => {
            // ∅
            o.add_squircle_ring(600.0, mid, 360.0, 360.0, s * 0.88, s * 0.82, 0.22);
            o.add_stroke_segment(220.0, 80.0, 980.0, cap - 80.0, s * 0.90);
        }
        0x2206 => {
            // ∆
            o.add_stroke_polyline(
                &[(180.0, 60.0), (600.0, cap * 0.94), (1020.0, 60.0)],
                s,
                true,
            );
        }
        0x2207 => {
            // ∇
            o.add_stroke_polyline(
                &[(180.0, cap * 0.94), (600.0, 60.0), (1020.0, cap * 0.94)],
                s,
                true,
            );
        }
        0x2208 | 0x2209 => {
            // ∈ ∉
            o.add_stroke_arc_flat(620.0, mid, 340.0, 340.0, PI * 0.5, PI * 1.5, s, 16);
            o.add_stroke_segment(620.0, mid + 340.0, 940.0, mid + 340.0, s);
            o.add_stroke_segment(620.0, mid - 340.0, 940.0, mid - 340.0, s);
            o.add_stroke_segment(280.0, mid, 940.0, mid, s);
            if cp == 0x2209 {
                o.add_stroke_segment(280.0, mid - 460.0, 900.0, mid + 460.0, s * 0.88);
            }
        }
        0x220B => {
            // ∋
            o.add_stroke_arc_flat(580.0, mid, 340.0, 340.0, -PI * 0.5, PI * 0.5, s, 16);
            o.add_stroke_segment(260.0, mid + 340.0, 580.0, mid + 340.0, s);
            o.add_stroke_segment(260.0, mid - 340.0, 580.0, mid - 340.0, s);
            o.add_stroke_segment(260.0, mid, 920.0, mid, s);
        }
        0x220F => {
            // ∏
            o.add_stroke_segment(180.0, cap * 0.94, 1020.0, cap * 0.94, s);
            o.add_stroke_segment(300.0, cap * 0.94, 300.0, 40.0, s);
            o.add_stroke_segment(900.0, cap * 0.94, 900.0, 40.0, s);
        }
        0x2211 => {
            // ∑
            o.add_stroke_polyline_flat(
                &[
                    (980.0, cap * 0.94),
                    (200.0, cap * 0.94),
                    (640.0, mid),
                    (200.0, 40.0),
                    (980.0, 40.0),
                ],
                s,
            );
        }
        0x2212 => {
            // −
            o.add_stroke_segment(180.0, mid, 1020.0, mid, s);
        }
        0x2213 => {
            // ∓
            o.add_stroke_segment(200.0, mid + 240.0, 1000.0, mid + 240.0, s);
            o.add_stroke_segment(200.0, mid - 120.0, 1000.0, mid - 120.0, s);
            o.add_stroke_segment(600.0, mid - 440.0, 600.0, mid + 140.0, s);
        }
        0x2218 => {
            // ∘
            o.add_ring(600.0, mid, 190.0, (190.0 - s * 0.72).max(55.0));
        }
        0x2219 | 0x22C5 => {
            // ∙ ⋅
            o.add_circle(600.0, mid, s * 0.72, true);
        }
        0x221A => {
            // √
            o.add_stroke_polyline_flat(
                &[
                    (140.0, mid),
                    (310.0, mid - 160.0),
                    (470.0, 20.0),
                    (880.0, cap * 0.98),
                    (1080.0, cap * 0.98),
                ],
                s,
            );
        }
        0x221D => {
            // ∝
            o.add_stroke_arc_flat(390.0, mid, 230.0, 210.0, PI * 0.25, PI * 1.75, s, 14);
            o.add_stroke_segment(555.0, mid + 150.0, 990.0, mid - 190.0, s);
            o.add_stroke_segment(555.0, mid - 150.0, 990.0, mid + 190.0, s);
        }
        0x221E => {
            // ∞
            o.add_ring(370.0, mid, 230.0, (230.0 - s * 0.78).max(70.0));
            o.add_ring(830.0, mid, 230.0, (230.0 - s * 0.78).max(70.0));
        }
        0x2227 => {
            // ∧
            o.add_stroke_polyline_flat(&[(220.0, 120.0), (600.0, cap * 0.88), (980.0, 120.0)], s);
        }
        0x2228 => {
            // ∨
            o.add_stroke_polyline_flat(
                &[(220.0, cap * 0.88), (600.0, 120.0), (980.0, cap * 0.88)],
                s,
            );
        }
        0x2229 => {
            // ∩
            o.add_stroke_arc_flat(600.0, mid - 60.0, 320.0, 340.0, 0.0, PI, s, 16);
            o.add_stroke_segment(280.0, mid - 60.0, 280.0, 80.0, s);
            o.add_stroke_segment(920.0, mid - 60.0, 920.0, 80.0, s);
        }
        0x222A => {
            // ∪
            o.add_stroke_arc_flat(600.0, mid + 60.0, 320.0, 340.0, PI, PI * 2.0, s, 16);
            o.add_stroke_segment(280.0, mid + 60.0, 280.0, cap - 80.0, s);
            o.add_stroke_segment(920.0, mid + 60.0, 920.0, cap - 80.0, s);
        }
        0x222B => {
            // ∫
            o.add_stroke_arc_flat(730.0, cap * 0.86, 150.0, 160.0, 0.25, PI, s, 12);
            o.add_stroke_segment(580.0, cap * 0.86, 580.0, 60.0, s);
            o.add_stroke_arc_flat(430.0, 60.0, 150.0, 160.0, PI, PI * 1.95, s, 12);
        }
        0x2234 => {
            // ∴
            o.add_circle(600.0, mid + 240.0, s * 0.65, true);
            o.add_circle(340.0, mid - 180.0, s * 0.65, true);
            o.add_circle(860.0, mid - 180.0, s * 0.65, true);
        }
        0x2235 => {
            // ∵
            o.add_circle(340.0, mid + 220.0, s * 0.65, true);
            o.add_circle(860.0, mid + 220.0, s * 0.65, true);
            o.add_circle(600.0, mid - 180.0, s * 0.65, true);
        }
        0x223C => {
            // ∼
            o.add_stroke_polyline_flat(
                &[
                    (180.0, mid - 50.0),
                    (420.0, mid + 110.0),
                    (780.0, mid - 110.0),
                    (1020.0, mid + 50.0),
                ],
                s,
            );
        }
        0x2248 => {
            // ≈
            o.add_stroke_polyline_flat(
                &[
                    (180.0, mid + 90.0),
                    (420.0, mid + 220.0),
                    (780.0, mid + 40.0),
                    (1020.0, mid + 170.0),
                ],
                s * 0.90,
            );
            o.add_stroke_polyline_flat(
                &[
                    (180.0, mid - 170.0),
                    (420.0, mid - 40.0),
                    (780.0, mid - 220.0),
                    (1020.0, mid - 90.0),
                ],
                s * 0.90,
            );
        }
        0x2260 => {
            // ≠
            o.add_stroke_segment(180.0, mid + 170.0, 1020.0, mid + 170.0, s);
            o.add_stroke_segment(180.0, mid - 170.0, 1020.0, mid - 170.0, s);
            o.add_stroke_segment(360.0, mid - 460.0, 840.0, mid + 460.0, s * 0.90);
        }
        0x2261 | 0x2262 => {
            // ≡ ≢
            o.add_stroke_segment(180.0, mid + 260.0, 1020.0, mid + 260.0, s);
            o.add_stroke_segment(180.0, mid, 1020.0, mid, s);
            o.add_stroke_segment(180.0, mid - 260.0, 1020.0, mid - 260.0, s);
            if cp == 0x2262 {
                o.add_stroke_segment(340.0, mid - 460.0, 860.0, mid + 460.0, s * 0.90);
            }
        }
        0x2264 => {
            // ≤
            o.add_stroke_polyline_flat(
                &[
                    (960.0, mid + 380.0),
                    (220.0, mid + 80.0),
                    (960.0, mid - 220.0),
                ],
                s,
            );
            o.add_stroke_segment(220.0, mid - 390.0, 960.0, mid - 390.0, s);
        }
        0x2265 => {
            // ≥
            o.add_stroke_polyline_flat(
                &[
                    (240.0, mid + 380.0),
                    (980.0, mid + 80.0),
                    (240.0, mid - 220.0),
                ],
                s,
            );
            o.add_stroke_segment(240.0, mid - 390.0, 980.0, mid - 390.0, s);
        }
        0x2282 | 0x2286 => {
            // ⊂ ⊆
            let yo = if cp == 0x2286 { 70.0 } else { 0.0 };
            o.add_stroke_arc_flat(560.0, mid + yo, 300.0, 290.0, PI * 0.5, PI * 1.5, s, 16);
            o.add_stroke_segment(560.0, mid + yo + 290.0, 940.0, mid + yo + 290.0, s);
            o.add_stroke_segment(560.0, mid + yo - 290.0, 940.0, mid + yo - 290.0, s);
            if cp == 0x2286 {
                o.add_stroke_segment(240.0, mid - 390.0, 940.0, mid - 390.0, s);
            }
        }
        0x2283 | 0x2287 => {
            // ⊃ ⊇
            let yo = if cp == 0x2287 { 70.0 } else { 0.0 };
            o.add_stroke_arc_flat(640.0, mid + yo, 300.0, 290.0, -PI * 0.5, PI * 0.5, s, 16);
            o.add_stroke_segment(260.0, mid + yo + 290.0, 640.0, mid + yo + 290.0, s);
            o.add_stroke_segment(260.0, mid + yo - 290.0, 640.0, mid + yo - 290.0, s);
            if cp == 0x2287 {
                o.add_stroke_segment(260.0, mid - 390.0, 960.0, mid - 390.0, s);
            }
        }
        0x2295 => {
            // ⊕
            o.add_squircle_ring(600.0, mid, 380.0, 380.0, s * 0.82, s * 0.78, 0.22);
            o.add_stroke_segment(240.0, mid, 960.0, mid, s * 0.82);
            o.add_stroke_segment(600.0, mid - 360.0, 600.0, mid + 360.0, s * 0.82);
        }
        0x22A2 => {
            // ⊢
            o.add_stroke_segment(300.0, cap * 0.88, 300.0, 80.0, s);
            o.add_stroke_segment(300.0, mid, 940.0, mid, s);
        }
        0x22A3 => {
            // ⊣
            o.add_stroke_segment(900.0, cap * 0.88, 900.0, 80.0, s);
            o.add_stroke_segment(260.0, mid, 900.0, mid, s);
        }
        0x22A4 => {
            // ⊤
            o.add_stroke_segment(180.0, cap * 0.86, 1020.0, cap * 0.86, s);
            o.add_stroke_segment(600.0, cap * 0.86, 600.0, 80.0, s);
        }
        0x22A5 => {
            // ⊥
            o.add_stroke_segment(180.0, 120.0, 1020.0, 120.0, s);
            o.add_stroke_segment(600.0, 120.0, 600.0, cap * 0.88, s);
        }
        0x22A8 => {
            // ⊨
            o.add_stroke_segment(280.0, cap * 0.88, 280.0, 80.0, s);
            o.add_stroke_segment(280.0, mid + 170.0, 960.0, mid + 170.0, s);
            o.add_stroke_segment(280.0, mid - 170.0, 960.0, mid - 170.0, s);
        }
        _ => {
            o.add_stroke_rect(260.0, 200.0, 940.0, cap - 200.0, s);
        }
    }
    (MONO_ADVANCE, o)
}

/// Builds Extended Latin (Latin-1 Supplement, Latin Extended-A, Sanskrit IAST),
/// full Greek alphabet, and Mathematical Operators.
///
/// Zero codepoints overlap with `crate::latin::build_latin_and_symbols`.
#[must_use]
pub fn build_extended_scripts(
    weight: FontWeight,
    style: FontStyle,
    metric_mode: GlyphMetricMode,
) -> Vec<GeneratedGlyph> {
    let master = TypefaceMaster::new(weight, style, metric_mode);
    let mut out = Vec::with_capacity(240);

    // 1. Latin-1 special punctuation/currency/ligatures + Euro
    let specials: &[(u32, &str)] = &[
        (0x00A1, "exclamdown"),
        (0x00A2, "cent"),
        (0x00A3, "sterling"),
        (0x00A4, "currency"),
        (0x00A5, "yen"),
        (0x00A6, "brokenbar"),
        (0x00A8, "dieresis"),
        (0x00A9, "copyright"),
        (0x00AA, "ordfeminine"),
        (0x00AB, "guillemotleft"),
        (0x00AC, "logicalnot"),
        (0x00AE, "registered"),
        (0x00AF, "macron"),
        (0x00B2, "twosuperior"),
        (0x00B3, "threesuperior"),
        (0x00B4, "acute"),
        (0x00B5, "mu"),
        (0x00B6, "paragraph"),
        (0x00B8, "cedilla"),
        (0x00B9, "onesuperior"),
        (0x00BA, "ordmasculine"),
        (0x00BB, "guillemotright"),
        (0x00BC, "onequarter"),
        (0x00BD, "onehalf"),
        (0x00BE, "threequarters"),
        (0x00BF, "questiondown"),
        (0x00C6, "AE"),
        (0x00D0, "Eth"),
        (0x00DE, "Thorn"),
        (0x00DF, "germandbls"),
        (0x00E6, "ae"),
        (0x00F0, "eth"),
        (0x00FE, "thorn"),
        (0x0131, "dotlessi"),
        (0x0152, "OE"),
        (0x0153, "oe"),
        (0x20AC, "Euro"),
    ];
    for &(cp, name) in specials {
        let (adv, o) = draw_latin_special(cp, master);
        out.push(finalize_glyph(cp, name, adv, o, style, metric_mode));
    }

    // 2. Composed Latin-1 Supplement + Latin Extended-A core + Sanskrit IAST
    let accented: &[(u32, &str, char, &[Mark])] = &[
        // Latin-1 Upper
        (0x00C0, "Agrave", 'A', &[Mark::Grave]),
        (0x00C1, "Aacute", 'A', &[Mark::Acute]),
        (0x00C2, "Acircumflex", 'A', &[Mark::Circumflex]),
        (0x00C3, "Atilde", 'A', &[Mark::Tilde]),
        (0x00C4, "Adieresis", 'A', &[Mark::Diaeresis]),
        (0x00C5, "Aring", 'A', &[Mark::Ring]),
        (0x00C7, "Ccedilla", 'C', &[Mark::Cedilla]),
        (0x00C8, "Egrave", 'E', &[Mark::Grave]),
        (0x00C9, "Eacute", 'E', &[Mark::Acute]),
        (0x00CA, "Ecircumflex", 'E', &[Mark::Circumflex]),
        (0x00CB, "Edieresis", 'E', &[Mark::Diaeresis]),
        (0x00CC, "Igrave", 'I', &[Mark::Grave]),
        (0x00CD, "Iacute", 'I', &[Mark::Acute]),
        (0x00CE, "Icircumflex", 'I', &[Mark::Circumflex]),
        (0x00CF, "Idieresis", 'I', &[Mark::Diaeresis]),
        (0x00D1, "Ntilde", 'N', &[Mark::Tilde]),
        (0x00D2, "Ograve", 'O', &[Mark::Grave]),
        (0x00D3, "Oacute", 'O', &[Mark::Acute]),
        (0x00D4, "Ocircumflex", 'O', &[Mark::Circumflex]),
        (0x00D5, "Otilde", 'O', &[Mark::Tilde]),
        (0x00D6, "Odieresis", 'O', &[Mark::Diaeresis]),
        (0x00D8, "Oslash", 'O', &[Mark::Slash]),
        (0x00D9, "Ugrave", 'U', &[Mark::Grave]),
        (0x00DA, "Uacute", 'U', &[Mark::Acute]),
        (0x00DB, "Ucircumflex", 'U', &[Mark::Circumflex]),
        (0x00DC, "Udieresis", 'U', &[Mark::Diaeresis]),
        (0x00DD, "Yacute", 'Y', &[Mark::Acute]),
        // Latin-1 Lower
        (0x00E0, "agrave", 'a', &[Mark::Grave]),
        (0x00E1, "aacute", 'a', &[Mark::Acute]),
        (0x00E2, "acircumflex", 'a', &[Mark::Circumflex]),
        (0x00E3, "atilde", 'a', &[Mark::Tilde]),
        (0x00E4, "adieresis", 'a', &[Mark::Diaeresis]),
        (0x00E5, "aring", 'a', &[Mark::Ring]),
        (0x00E7, "ccedilla", 'c', &[Mark::Cedilla]),
        (0x00E8, "egrave", 'e', &[Mark::Grave]),
        (0x00E9, "eacute", 'e', &[Mark::Acute]),
        (0x00EA, "ecircumflex", 'e', &[Mark::Circumflex]),
        (0x00EB, "edieresis", 'e', &[Mark::Diaeresis]),
        (0x00EC, "igrave", 'i', &[Mark::Grave]),
        (0x00ED, "iacute", 'i', &[Mark::Acute]),
        (0x00EE, "icircumflex", 'i', &[Mark::Circumflex]),
        (0x00EF, "idieresis", 'i', &[Mark::Diaeresis]),
        (0x00F1, "ntilde", 'n', &[Mark::Tilde]),
        (0x00F2, "ograve", 'o', &[Mark::Grave]),
        (0x00F3, "oacute", 'o', &[Mark::Acute]),
        (0x00F4, "ocircumflex", 'o', &[Mark::Circumflex]),
        (0x00F5, "otilde", 'o', &[Mark::Tilde]),
        (0x00F6, "odieresis", 'o', &[Mark::Diaeresis]),
        (0x00F8, "oslash", 'o', &[Mark::Slash]),
        (0x00F9, "ugrave", 'u', &[Mark::Grave]),
        (0x00FA, "uacute", 'u', &[Mark::Acute]),
        (0x00FB, "ucircumflex", 'u', &[Mark::Circumflex]),
        (0x00FC, "udieresis", 'u', &[Mark::Diaeresis]),
        (0x00FD, "yacute", 'y', &[Mark::Acute]),
        (0x00FF, "ydieresis", 'y', &[Mark::Diaeresis]),
        // Latin Extended-A core
        (0x0100, "Amacron", 'A', &[Mark::Macron]),
        (0x0101, "amacron", 'a', &[Mark::Macron]),
        (0x0102, "Abreve", 'A', &[Mark::Breve]),
        (0x0103, "abreve", 'a', &[Mark::Breve]),
        (0x0104, "Aogonek", 'A', &[Mark::Ogonek]),
        (0x0105, "aogonek", 'a', &[Mark::Ogonek]),
        (0x0106, "Cacute", 'C', &[Mark::Acute]),
        (0x0107, "cacute", 'c', &[Mark::Acute]),
        (0x010C, "Ccaron", 'C', &[Mark::Caron]),
        (0x010D, "ccaron", 'c', &[Mark::Caron]),
        (0x010E, "Dcaron", 'D', &[Mark::Caron]),
        (0x010F, "dcaron", 'd', &[Mark::Caron]),
        (0x0110, "Dcroat", 'D', &[Mark::StrokeBar]),
        (0x0111, "dcroat", 'd', &[Mark::StrokeBar]),
        (0x0112, "Emacron", 'E', &[Mark::Macron]),
        (0x0113, "emacron", 'e', &[Mark::Macron]),
        (0x011A, "Ecaron", 'E', &[Mark::Caron]),
        (0x011B, "ecaron", 'e', &[Mark::Caron]),
        (0x011E, "Gbreve", 'G', &[Mark::Breve]),
        (0x011F, "gbreve", 'g', &[Mark::Breve]),
        (0x012A, "Imacron", 'I', &[Mark::Macron]),
        (0x012B, "imacron", 'i', &[Mark::Macron]),
        (0x0130, "Idotaccent", 'I', &[Mark::DotAbove]),
        (0x0141, "Lslash", 'L', &[Mark::Slash]),
        (0x0142, "lslash", 'l', &[Mark::Slash]),
        (0x0143, "Nacute", 'N', &[Mark::Acute]),
        (0x0144, "nacute", 'n', &[Mark::Acute]),
        (0x0147, "Ncaron", 'N', &[Mark::Caron]),
        (0x0148, "ncaron", 'n', &[Mark::Caron]),
        (0x014C, "Omacron", 'O', &[Mark::Macron]),
        (0x014D, "omacron", 'o', &[Mark::Macron]),
        (0x0150, "Ohungarumlaut", 'O', &[Mark::DoubleAcute]),
        (0x0151, "ohungarumlaut", 'o', &[Mark::DoubleAcute]),
        (0x0158, "Rcaron", 'R', &[Mark::Caron]),
        (0x0159, "rcaron", 'r', &[Mark::Caron]),
        (0x015A, "Sacute", 'S', &[Mark::Acute]),
        (0x015B, "sacute", 's', &[Mark::Acute]),
        (0x015E, "Scedilla", 'S', &[Mark::Cedilla]),
        (0x015F, "scedilla", 's', &[Mark::Cedilla]),
        (0x0160, "Scaron", 'S', &[Mark::Caron]),
        (0x0161, "scaron", 's', &[Mark::Caron]),
        (0x0164, "Tcaron", 'T', &[Mark::Caron]),
        (0x0165, "tcaron", 't', &[Mark::Caron]),
        (0x016A, "Umacron", 'U', &[Mark::Macron]),
        (0x016B, "umacron", 'u', &[Mark::Macron]),
        (0x016E, "Uring", 'U', &[Mark::Ring]),
        (0x016F, "uring", 'u', &[Mark::Ring]),
        (0x0170, "Uhungarumlaut", 'U', &[Mark::DoubleAcute]),
        (0x0171, "uhungarumlaut", 'u', &[Mark::DoubleAcute]),
        (0x0179, "Zacute", 'Z', &[Mark::Acute]),
        (0x017A, "zacute", 'z', &[Mark::Acute]),
        (0x017B, "Zdotaccent", 'Z', &[Mark::DotAbove]),
        (0x017C, "zdotaccent", 'z', &[Mark::DotAbove]),
        (0x017D, "Zcaron", 'Z', &[Mark::Caron]),
        (0x017E, "zcaron", 'z', &[Mark::Caron]),
        // Sanskrit IAST (Latin Extended Additional U+1E00..=U+1EFF)
        (0x1E0C, "Ddotbelow", 'D', &[Mark::DotBelow]),
        (0x1E0D, "ddotbelow", 'd', &[Mark::DotBelow]),
        (0x1E24, "Hdotbelow", 'H', &[Mark::DotBelow]),
        (0x1E25, "hdotbelow", 'h', &[Mark::DotBelow]),
        (0x1E36, "Ldotbelow", 'L', &[Mark::DotBelow]),
        (0x1E37, "ldotbelow", 'l', &[Mark::DotBelow]),
        (
            0x1E38,
            "Ldotbelowmacron",
            'L',
            &[Mark::DotBelow, Mark::Macron],
        ),
        (
            0x1E39,
            "ldotbelowmacron",
            'l',
            &[Mark::DotBelow, Mark::Macron],
        ),
        (0x1E42, "Mdotbelow", 'M', &[Mark::DotBelow]),
        (0x1E43, "mdotbelow", 'm', &[Mark::DotBelow]),
        (0x1E44, "Ndotaccent", 'N', &[Mark::DotAbove]),
        (0x1E45, "ndotaccent", 'n', &[Mark::DotAbove]),
        (0x1E46, "Ndotbelow", 'N', &[Mark::DotBelow]),
        (0x1E47, "ndotbelow", 'n', &[Mark::DotBelow]),
        (0x1E5A, "Rdotbelow", 'R', &[Mark::DotBelow]),
        (0x1E5B, "rdotbelow", 'r', &[Mark::DotBelow]),
        (
            0x1E5C,
            "Rdotbelowmacron",
            'R',
            &[Mark::DotBelow, Mark::Macron],
        ),
        (
            0x1E5D,
            "rdotbelowmacron",
            'r',
            &[Mark::DotBelow, Mark::Macron],
        ),
        (0x1E62, "Sdotbelow", 'S', &[Mark::DotBelow]),
        (0x1E63, "sdotbelow", 's', &[Mark::DotBelow]),
        (0x1E6C, "Tdotbelow", 'T', &[Mark::DotBelow]),
        (0x1E6D, "tdotbelow", 't', &[Mark::DotBelow]),
    ];
    for &(cp, name, base, marks) in accented {
        let (adv, o) = compose_accented(base, marks, master);
        out.push(finalize_glyph_inner(
            cp,
            name,
            adv,
            o,
            style,
            metric_mode,
            false,
        ));
    }

    // 3. Full Greek alphabet (44 new glyphs; skips 0x0394, 0x03A6, 0x03A8, 0x03BB, 0x03C8)
    let greek: &[(u32, &str)] = &[
        (0x0391, "Alpha"),
        (0x0392, "Beta"),
        (0x0393, "Gamma"),
        (0x0395, "Epsilon"),
        (0x0396, "Zeta"),
        (0x0397, "Eta"),
        (0x0398, "Theta"),
        (0x0399, "Iota"),
        (0x039A, "Kappa"),
        (0x039B, "Lambda"),
        (0x039C, "Mu"),
        (0x039D, "Nu"),
        (0x039E, "Xi"),
        (0x039F, "Omicron"),
        (0x03A0, "Pi"),
        (0x03A1, "Rho"),
        (0x03A3, "Sigma"),
        (0x03A4, "Tau"),
        (0x03A5, "Upsilon"),
        (0x03A7, "Chi"),
        (0x03A9, "Omega"),
        (0x03B1, "alpha"),
        (0x03B2, "beta"),
        (0x03B3, "gamma"),
        (0x03B4, "delta"),
        (0x03B5, "epsilon"),
        (0x03B6, "zeta"),
        (0x03B7, "eta"),
        (0x03B8, "theta"),
        (0x03B9, "iota"),
        (0x03BA, "kappa"),
        (0x03BC, "mu_greek"),
        (0x03BD, "nu"),
        (0x03BE, "xi"),
        (0x03BF, "omicron"),
        (0x03C0, "pi"),
        (0x03C1, "rho"),
        (0x03C2, "sigmafinal"),
        (0x03C3, "sigma"),
        (0x03C4, "tau"),
        (0x03C5, "upsilon"),
        (0x03C6, "phi"),
        (0x03C7, "chi"),
        (0x03C9, "omega"),
    ];
    for &(cp, name) in greek {
        let (adv, o) = draw_greek(cp, master);
        out.push(finalize_glyph(cp, name, adv, o, style, metric_mode));
    }

    // 4. Mathematical Operators (38+ new glyphs; skips 0x2297..=0x2299, 0x229E, 0x22A0)
    let math_ops: &[(u32, &str)] = &[
        (0x2200, "forall"),
        (0x2202, "partialdiff"),
        (0x2203, "exists"),
        (0x2205, "emptyset"),
        (0x2206, "increment"),
        (0x2207, "gradient"),
        (0x2208, "element"),
        (0x2209, "notelement"),
        (0x220B, "suchthat"),
        (0x220F, "product"),
        (0x2211, "summation"),
        (0x2212, "minus"),
        (0x2213, "minusplus"),
        (0x2218, "ringoperator"),
        (0x2219, "bulletoperator"),
        (0x221A, "radical"),
        (0x221D, "proportional"),
        (0x221E, "infinity"),
        (0x2227, "logicaland"),
        (0x2228, "logicalor"),
        (0x2229, "intersection"),
        (0x222A, "union"),
        (0x222B, "integral"),
        (0x2234, "therefore"),
        (0x2235, "because"),
        (0x223C, "similar"),
        (0x2248, "approxequal"),
        (0x2260, "notequal"),
        (0x2261, "equivalence"),
        (0x2262, "notequivalence"),
        (0x2264, "lessequal"),
        (0x2265, "greaterequal"),
        (0x2282, "propersubset"),
        (0x2283, "propersuperset"),
        (0x2286, "reflexsubset"),
        (0x2287, "reflexsuperset"),
        (0x2295, "circleplus"),
        (0x22A2, "righttack"),
        (0x22A3, "lefttack"),
        (0x22A4, "downtack"),
        (0x22A5, "uptack"),
        (0x22A8, "models"),
        (0x22C5, "dotmath"),
    ];
    for &(cp, name) in math_ops {
        let (adv, o) = draw_math_op(cp, weight);
        out.push(finalize_glyph(cp, name, adv, o, style, metric_mode));
    }

    // 5. Blackboard-bold mathematical number sets (ℂ ℕ ℚ ℝ ℤ)
    let blackboard: &[(u32, &str)] = &[
        (0x2102, "double_C"),
        (0x2115, "double_N"),
        (0x211A, "double_Q"),
        (0x211D, "double_R"),
        (0x2124, "double_Z"),
    ];
    for &(cp, name) in blackboard {
        let (adv, o) = draw_blackboard(cp, weight, master);
        out.push(finalize_glyph(cp, name, adv, o, style, metric_mode));
    }

    out
}

/// Draws clean-room blackboard-bold number sets (`ℂ ℕ ℚ ℝ ℤ`) matched to `CAP_HEIGHT`
/// with open double-stroke channels (>= 140 UPEM Regular, >= 105 UPEM Bold).
fn draw_blackboard(cp: u32, weight: FontWeight, master: TypefaceMaster) -> (u16, GlyphOutline) {
    let s = match weight {
        FontWeight::Regular => 92.0,
        FontWeight::Bold => 130.0,
    };
    let cap = f64::from(CAP_HEIGHT);
    let mut o = GlyphOutline::empty();
    let adv: u16 = match cp {
        0x2102 => {
            // ℂ
            o.add_stroke_arc_flat(
                640.0,
                cap * 0.5,
                460.0,
                cap * 0.50 + 20.0,
                0.72,
                2.0 * PI - 0.72,
                s,
                24,
            );
            o.add_vstem(435.0, cap * 0.14, cap * 0.86, s * 0.90);
            1180
        }
        0x2115 => {
            // ℕ
            o.add_vstem(190.0, 0.0, cap, s);
            o.add_vstem(1010.0, 0.0, cap, s);
            o.add_stroke_segment(190.0, cap - s * 0.4, 740.0, s * 0.4, s * 0.95);
            o.add_stroke_segment(460.0, cap - s * 0.4, 1010.0, s * 0.4, s * 0.95);
            o.add_hbar(190.0 - s * 0.48, 460.0 + s * 0.25, cap - s * 0.46, s * 0.92);
            o.add_hbar(740.0 - s * 0.25, 1010.0 + s * 0.48, s * 0.46, s * 0.92);
            MONO_ADVANCE
        }
        0x211A => {
            // ℚ
            o.add_squircle_ring(
                600.0,
                cap * 0.5,
                465.0,
                cap * 0.50 + 20.0,
                s,
                s * 0.94,
                0.28,
            );
            o.add_vstem(435.0, cap * 0.14, cap * 0.86, s * 0.88);
            o.add_stroke_segment(670.0, cap * 0.24, 1050.0, -70.0, s * 0.96);
            MONO_ADVANCE
        }
        0x211D => {
            // ℝ
            o.add_vstem(185.0, 0.0, cap, s);
            o.add_vstem(435.0, 0.0, cap, s);
            o.add_hbar(140.0, 720.0, cap - s * 0.46, s * 0.94);
            o.add_hbar(140.0, 720.0, cap * 0.49, s * 0.92);
            o.add_stroke_arc_flat(
                720.0,
                cap * 0.745,
                290.0,
                cap * 0.255 - s * 0.46,
                -PI * 0.5,
                PI * 0.5,
                s * 0.94,
                16,
            );
            o.add_stroke_segment(660.0, cap * 0.49, 1040.0, 0.0, s * 0.96);
            1180
        }
        0x2124 => {
            // ℤ
            o.add_hbar(170.0, 1030.0, cap - s * 0.46, s);
            o.add_hbar(170.0, 1030.0, s * 0.46, s);
            o.add_stroke_segment(760.0, cap - s * 0.35, 175.0, s * 0.35, s * 0.92);
            o.add_stroke_segment(1025.0, cap - s * 0.35, 440.0, s * 0.35, s * 0.92);
            MONO_ADVANCE
        }
        _ => {
            let (a, g) = draw_ascii_with_master('?', master);
            o = g;
            a
        }
    };
    (adv, o)
}
