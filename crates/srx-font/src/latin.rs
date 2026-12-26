//! Clean-room geometric-grotesque Latin, Greek, status, Box Drawing, and Block Element generator.
//!
//! Emits both proportional Normal (`ui-sans`) metrics and strict fixed-width `1200` Mono metrics.

use crate::outline::{
    ASCENDER, CAP_HEIGHT, DESCENDER, GlyphOutline, ITALIC_SLANT_TAN, MONO_ADVANCE, OVERSHOOT,
    X_HEIGHT,
};

/// Font slope/style selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontStyle {
    Upright,
    Italic,
}

impl FontStyle {
    #[must_use]
    pub const fn is_italic(self) -> bool {
        matches!(self, Self::Italic)
    }

    #[must_use]
    pub const fn subfamily(self, weight: FontWeight) -> &'static str {
        match (weight, self) {
            (FontWeight::Regular, Self::Upright) => "Regular",
            (FontWeight::Bold, Self::Upright) => "Bold",
            (FontWeight::Regular, Self::Italic) => "Italic",
            (FontWeight::Bold, Self::Italic) => "Bold Italic",
        }
    }

    #[must_use]
    pub const fn file_suffix(self, weight: FontWeight) -> &'static str {
        match (weight, self) {
            (FontWeight::Regular, Self::Upright) => "Regular",
            (FontWeight::Bold, Self::Upright) => "Bold",
            (FontWeight::Regular, Self::Italic) => "Italic",
            (FontWeight::Bold, Self::Italic) => "BoldItalic",
        }
    }
}

/// Font weight selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontWeight {
    Regular,
    Bold,
}

impl FontWeight {
    #[must_use]
    pub const fn stroke(self) -> f64 {
        match self {
            Self::Regular => 196.0,
            Self::Bold => 290.0,
        }
    }

    #[must_use]
    pub const fn os2_weight_class(self) -> u16 {
        match self {
            Self::Regular => 400,
            Self::Bold => 700,
        }
    }

    #[must_use]
    pub const fn subfamily(self) -> &'static str {
        match self {
            Self::Regular => "Regular",
            Self::Bold => "Bold",
        }
    }

    #[must_use]
    pub const fn svg_stroke_px(self) -> f64 {
        match self {
            Self::Regular => 1.55,
            Self::Bold => 2.15,
        }
    }
}

/// Parametric neo-grotesque typeface master controlling stem weight, contrast,
/// overshoot, ink traps, slant, cursive italic anatomy, and native Mono metrics.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TypefaceMaster {
    pub v_stem: f64,
    pub h_bar: f64,
    pub diag_stem: f64,
    pub overshoot: f64,
    pub cap: f64,
    pub xh: f64,
    pub desc: f64,
    pub ink_trap: f64,
    pub slant_tan: f64,
    pub cursive: bool,
    pub mono: bool,
}

impl TypefaceMaster {
    #[must_use]
    pub const fn new(weight: FontWeight, style: FontStyle, metric_mode: GlyphMetricMode) -> Self {
        let (v_stem, h_bar, diag_stem, ink_trap) = match weight {
            FontWeight::Regular => (196.0, 168.0, 182.0, 22.0),
            FontWeight::Bold => (290.0, 248.0, 268.0, 32.0),
        };
        let slant_tan = if style.is_italic() {
            ITALIC_SLANT_TAN
        } else {
            0.0
        };
        Self {
            v_stem,
            h_bar,
            diag_stem,
            overshoot: OVERSHOOT as f64,
            cap: CAP_HEIGHT as f64,
            xh: X_HEIGHT as f64,
            desc: -380.0,
            ink_trap,
            slant_tan,
            cursive: style.is_italic(),
            mono: matches!(metric_mode, GlyphMetricMode::Mono),
        }
    }
}

/// Latin glyph metric mode: proportional Normal vs strict single-cell Mono.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlyphMetricMode {
    Proportional,
    Mono,
}

/// Single generated glyph ready for SFNT packing.
#[derive(Debug, Clone)]
pub struct GeneratedGlyph {
    pub name: String,
    pub codepoints: Vec<u32>,
    pub advance: u16,
    pub outline: GlyphOutline,
}

/// Generates the `.notdef` glyph (always glyph ID 0).
#[must_use]
pub fn build_notdef(weight: FontWeight) -> GeneratedGlyph {
    let w = weight.stroke() * 0.72;
    let mut o = GlyphOutline::empty();
    o.add_stroke_rect(140.0, 0.0, 1060.0, f64::from(CAP_HEIGHT), w);
    o.add_stroke_segment(160.0, 40.0, 1040.0, f64::from(CAP_HEIGHT) - 40.0, w * 0.75);
    o.add_stroke_segment(1040.0, 40.0, 160.0, f64::from(CAP_HEIGHT) - 40.0, w * 0.75);
    GeneratedGlyph {
        name: ".notdef".to_owned(),
        codepoints: Vec::new(),
        advance: MONO_ADVANCE,
        outline: o,
    }
}

/// Generates full Latin, BMP Greek/math/status, Box Drawing, and Block Elements.
///
/// Box Drawing (`U+2500..=U+257F`) and Block Elements (`U+2580..=U+259F`) stay strictly
/// upright even in `FontStyle::Italic` so terminal grid lines join cleanly.
#[must_use]
pub fn build_latin_and_symbols(
    weight: FontWeight,
    style: FontStyle,
    metric_mode: GlyphMetricMode,
) -> Vec<GeneratedGlyph> {
    let mut glyphs = Vec::with_capacity(300);
    let italic_pivot = f64::from(X_HEIGHT) * 0.35;

    // Space and NBSP
    let space_adv = match metric_mode {
        GlyphMetricMode::Mono => MONO_ADVANCE,
        GlyphMetricMode::Proportional => 480,
    };
    glyphs.push(GeneratedGlyph {
        name: "space".to_owned(),
        codepoints: vec![0x0020, 0x00A0],
        advance: space_adv,
        outline: GlyphOutline::empty(),
    });

    let master = TypefaceMaster::new(weight, style, metric_mode);
    // Printable ASCII 0x21..=0x7E
    for cp in 0x0021u32..=0x007Eu32 {
        let ch = char::from_u32(cp).unwrap_or('?');
        let (raw_w, mut o) = draw_ascii_with_master(ch, master);
        let advance = match metric_mode {
            GlyphMetricMode::Mono => {
                // Phase 1 Mono masters encode intentional optical sidebearings inside [0, 1228].
                if style.is_italic() {
                    o.shear_italic(master.slant_tan, italic_pivot);
                }
                MONO_ADVANCE
            }
            GlyphMetricMode::Proportional => {
                if style.is_italic() {
                    o.shear_italic(master.slant_tan, italic_pivot);
                }
                raw_w
            }
        };
        glyphs.push(GeneratedGlyph {
            name: ascii_glyph_name(ch),
            codepoints: vec![cp],
            advance,
            outline: o,
        });
    }

    // Core Greek, math, arrows, and Sharbh BMP status symbols
    let extras: &[(u32, &str)] = &[
        (0x00B0, "degree"),
        (0x00B1, "plusminus"),
        (0x00D7, "multiply"),
        (0x00F7, "divide"),
        (0x0394, "Delta"),
        (0x03A6, "Phi"),
        (0x03A8, "Psi"),
        (0x03BB, "lambda"),
        (0x03C8, "psi"),
        (0x2013, "endash"),
        (0x2014, "emdash"),
        (0x2026, "ellipsis"),
        (0x2190, "arrowleft"),
        (0x2191, "arrowup"),
        (0x2192, "arrowright"),
        (0x2193, "arrowdown"),
        (0x2194, "arrowboth"),
        (0x2195, "arrowupdn"),
        (0x25CB, "circle_open"),
        (0x25CF, "circle_filled"),
        (0x25D0, "circle_half"),
        (0x25C8, "diamond_inner"),
        (0x25C6, "diamond_filled"),
        (0x25CE, "bullseye"),
        (0x25C9, "fisheye"),
        (0x25A1, "square_open"),
        (0x25A3, "square_inner"),
        (0x25B2, "triangle_up"),
        (0x25BC, "triangle_down"),
        (0x25B6, "triangle_right"),
        (0x25C0, "triangle_left"),
        (0x25D4, "quarter_circle"),
        (0x25E9, "square_half"),
        (0x25CC, "circle_dotted"),
        (0x25EB, "square_bisect"),
        (0x2610, "ballot_box"),
        (0x2611, "ballot_check"),
        (0x2612, "ballot_x"),
        (0x26A0, "warning"),
        (0x26A1, "lightning"),
        (0x2713, "check"),
        (0x2717, "cross"),
        (0x2716, "cross_heavy"),
        (0x27F3, "cw_arrow"),
        (0x2297, "circle_x"),
        (0x2298, "circle_slash"),
        (0x229E, "square_plus"),
        (0x22A0, "square_x"),
        (0x2299, "circle_dot"),
        (0x231B, "hourglass"),
        (0x25F7, "clock_quad"),
        (0x25F4, "circle_ul"),
        (0x26B7, "key_glyph"),
        (0x00A7, "section"),
        (0x00B7, "middot"),
    ];
    for &(cp, name) in extras {
        let mut o = draw_extra_symbol(cp, master);
        if style.is_italic() {
            o.shear_italic(ITALIC_SLANT_TAN, italic_pivot);
        }
        let adv = match metric_mode {
            GlyphMetricMode::Mono => {
                o.center_in_advance(MONO_ADVANCE);
                MONO_ADVANCE
            }
            GlyphMetricMode::Proportional => {
                let b = o.bbox();
                let natural = ((f64::from(b.x_max) - f64::from(b.x_min)) + 200.0)
                    .clamp(700.0, f64::from(MONO_ADVANCE));
                let target = natural.round() as u16;
                o.center_in_advance(target);
                target
            }
        };
        glyphs.push(GeneratedGlyph {
            name: name.to_owned(),
            codepoints: vec![cp],
            advance: adv,
            outline: o,
        });
    }

    // Full Box Drawing block U+2500..=U+257F (128 glyphs), exact edge-to-edge cell alignment.
    for cp in 0x2500u32..=0x257Fu32 {
        let o = draw_box_char(cp, weight);
        glyphs.push(GeneratedGlyph {
            name: format!("uni{cp:04X}"),
            codepoints: vec![cp],
            advance: MONO_ADVANCE,
            outline: o,
        });
    }

    // Full Block Elements U+2580..=U+259F (32 glyphs), exact edge-to-edge cell alignment.
    for cp in 0x2580u32..=0x259Fu32 {
        let o = draw_block_char(cp);
        glyphs.push(GeneratedGlyph {
            name: format!("uni{cp:04X}"),
            codepoints: vec![cp],
            advance: MONO_ADVANCE,
            outline: o,
        });
    }

    glyphs
}

fn ascii_glyph_name(ch: char) -> String {
    if ch.is_ascii_alphanumeric() {
        ch.to_string()
    } else {
        format!("uni{:04X}", ch as u32)
    }
}

/// Draws a neo-grotesque ampersand contour inside width `w` (shared with `ligatures.rs` for `&&`).
/// Dispatches printable ASCII glyphs to declarative zero-overlap Wave 9 spline masters
/// (fixed-width `1228` Mono or natural-width Proportional UI-Sans).
pub(crate) fn draw_ascii_with_master(ch: char, master: TypefaceMaster) -> (u16, GlyphOutline) {
    let weight = if master.v_stem >= 240.0 {
        FontWeight::Bold
    } else {
        FontWeight::Regular
    };
    if master.mono {
        crate::masters::compile_mono_ascii_upright(ch, weight, master.cursive)
    } else {
        crate::masters::sans::compile_sans_ascii_upright(ch, weight, master.cursive)
    }
}

fn draw_extra_symbol(cp: u32, master: TypefaceMaster) -> GlyphOutline {
    let v = master.v_stem;
    let h = master.h_bar;
    let d = master.diag_stem;
    let s = d * 0.90;
    let cx = 600.0;
    let cy = 620.0;
    let mut o = GlyphOutline::empty();
    match cp {
        0x00B0 => o.add_ring(cx, 1280.0, 175.0, (175.0 - s * 0.65).max(30.0)),
        0x00B1 => {
            o.add_hbar(220.0, 980.0, 760.0, h * 0.88);
            o.add_vstem(cx, 380.0, 1140.0, v * 0.96);
            o.add_hbar(220.0, 980.0, 180.0, h * 0.88);
        }
        0x00D7 => {
            o.add_stroke_segment(260.0, 280.0, 940.0, 960.0, d * 0.90);
            o.add_stroke_segment(940.0, 280.0, 260.0, 960.0, d * 0.90);
        }
        0x00F7 => {
            o.add_hbar(200.0, 1000.0, cy, h * 0.88);
            o.add_circle(cx, cy + 320.0, s * 0.72, true);
            o.add_circle(cx, cy - 320.0, s * 0.72, true);
        }
        0x0394 => {
            o.add_stroke_polyline(
                &[(160.0, 40.0), (cx, 1440.0), (1040.0, 40.0)],
                d * 0.94,
                true,
            );
        }
        0x03A6 => {
            o.add_vstem(cx, 0.0, 1460.0, v * 0.92);
            o.add_squircle_ring(cx, 730.0, 390.0, 415.0, v * 0.90, h * 0.96, 0.26);
        }
        0x03A8 => {
            o.add_vstem(cx, 0.0, 1460.0, v * 0.92);
            o.add_stroke_arc_flat(
                cx,
                920.0,
                380.0,
                380.0,
                std::f64::consts::PI,
                2.0 * std::f64::consts::PI,
                v * 0.96,
                16,
            );
            o.add_vstem(220.0, 920.0, 1320.0, v * 0.90);
            o.add_vstem(980.0, 920.0, 1320.0, v * 0.90);
        }
        0x03BB => {
            o.add_stroke_segment(240.0, 1440.0, 960.0, 0.0, d * 0.90);
            o.add_stroke_segment(620.0, 740.0, 220.0, 0.0, d * 0.90);
        }
        0x03C8 => {
            o.add_vstem(cx, -260.0, 1080.0, v * 0.90);
            o.add_stroke_arc_flat(
                cx,
                660.0,
                340.0,
                360.0,
                std::f64::consts::PI,
                2.0 * std::f64::consts::PI,
                v * 0.96,
                14,
            );
            o.add_vstem(260.0, 660.0, 1060.0, v * 0.96);
            o.add_vstem(940.0, 660.0, 1060.0, v * 0.96);
        }
        0x2013 => o.add_hbar(120.0, 1080.0, cy, h * 0.88),
        0x2014 => o.add_hbar(0.0, f64::from(MONO_ADVANCE), cy, h * 0.88),
        0x2026 => {
            o.add_circle(220.0, 120.0, s * 0.65, true);
            o.add_circle(600.0, 120.0, s * 0.65, true);
            o.add_circle(980.0, 120.0, s * 0.65, true);
        }
        0x2190 => {
            o.add_hbar(160.0 + s * 0.55, 1060.0, cy, h * 0.90);
            o.add_stroke_polyline_flat(
                &[(480.0, cy + 320.0), (160.0, cy), (480.0, cy - 320.0)],
                d * 0.90,
            );
        }
        0x2191 => {
            o.add_vstem(cx, 120.0, 1180.0 - s * 0.55, v * 0.90);
            o.add_stroke_polyline_flat(
                &[(cx - 300.0, 860.0), (cx, 1180.0), (cx + 300.0, 860.0)],
                d * 0.90,
            );
        }
        0x2192 => {
            o.add_hbar(140.0, 1040.0 - s * 0.55, cy, h * 0.90);
            o.add_stroke_polyline_flat(
                &[(720.0, cy + 320.0), (1040.0, cy), (720.0, cy - 320.0)],
                d * 0.90,
            );
        }
        0x2193 => {
            o.add_vstem(cx, 120.0 + s * 0.55, 1180.0, v * 0.90);
            o.add_stroke_polyline_flat(
                &[(cx - 300.0, 440.0), (cx, 120.0), (cx + 300.0, 440.0)],
                d * 0.90,
            );
        }
        0x2194 => {
            o.add_hbar(120.0 + s * 0.55, 1080.0 - s * 0.55, cy, h * 0.88);
            o.add_stroke_polyline_flat(
                &[(380.0, cy + 280.0), (120.0, cy), (380.0, cy - 280.0)],
                d * 0.88,
            );
            o.add_stroke_polyline_flat(
                &[(820.0, cy + 280.0), (1080.0, cy), (820.0, cy - 280.0)],
                d * 0.88,
            );
        }
        0x2195 => {
            o.add_vstem(cx, 120.0 + s * 0.55, 1180.0 - s * 0.55, v * 0.96);
            o.add_stroke_polyline_flat(
                &[(cx - 260.0, 920.0), (cx, 1180.0), (cx + 260.0, 920.0)],
                d * 0.88,
            );
            o.add_stroke_polyline_flat(
                &[(cx - 260.0, 380.0), (cx, 120.0), (cx + 260.0, 380.0)],
                d * 0.88,
            );
        }
        0x25CB | 0x25CC => o.add_ring(cx, cy, 420.0, 420.0 - s * 0.86),
        0x25CF => o.add_circle(cx, cy, 410.0, true),
        0x25D0 | 0x25D4 => {
            o.add_ring(cx, cy, 420.0, 420.0 - s * 0.82);
            o.add_polygon(
                &[(cx, cy - 410.0), (cx - 410.0, cy), (cx, cy + 410.0)],
                true,
            );
        }
        0x25C8 => {
            o.add_stroke_polyline(
                &[
                    (cx, cy + 430.0),
                    (cx + 430.0, cy),
                    (cx, cy - 430.0),
                    (cx - 430.0, cy),
                ],
                s * 0.78,
                true,
            );
            o.add_polygon(
                &[
                    (cx, cy + 200.0),
                    (cx + 200.0, cy),
                    (cx, cy - 200.0),
                    (cx - 200.0, cy),
                ],
                true,
            );
        }
        0x25C6 => o.add_polygon(
            &[
                (cx, cy + 430.0),
                (cx + 430.0, cy),
                (cx, cy - 430.0),
                (cx - 430.0, cy),
            ],
            true,
        ),
        0x25CE | 0x25C9 | 0x2299 => {
            o.add_ring(cx, cy, 430.0, 430.0 - s * 0.78);
            o.add_circle(cx, cy, 180.0, true);
        }
        0x25A1 | 0x2610 => o.add_stroke_rect(200.0, 220.0, 1000.0, 1020.0, s * 0.82),
        0x25A3 => {
            o.add_stroke_rect(180.0, 200.0, 1020.0, 1040.0, s * 0.78);
            o.add_rect(380.0, 400.0, 820.0, 840.0, true);
        }
        0x25B2 => o.add_polygon(&[(cx, 1040.0), (160.0, 200.0), (1040.0, 200.0)], true),
        0x25BC => o.add_polygon(&[(cx, 200.0), (160.0, 1040.0), (1040.0, 1040.0)], true),
        0x25B6 => o.add_polygon(&[(240.0, 180.0), (1020.0, cy), (240.0, 1060.0)], true),
        0x25C0 => o.add_polygon(&[(960.0, 180.0), (180.0, cy), (960.0, 1060.0)], true),
        0x25E9 | 0x25EB => {
            o.add_stroke_rect(180.0, 200.0, 1020.0, 1040.0, s * 0.78);
            o.add_polygon(&[(180.0, 1040.0), (1020.0, 1040.0), (180.0, 200.0)], true);
        }
        0x2611 => {
            o.add_stroke_rect(180.0, 200.0, 1020.0, 1040.0, s * 0.76);
            o.add_stroke_polyline_flat(&[(320.0, 620.0), (520.0, 400.0), (880.0, 860.0)], s * 0.80);
        }
        0x2612 | 0x22A0 => {
            o.add_stroke_rect(180.0, 200.0, 1020.0, 1040.0, s * 0.76);
            o.add_stroke_segment(320.0, 340.0, 880.0, 900.0, s * 0.74);
            o.add_stroke_segment(880.0, 340.0, 320.0, 900.0, s * 0.74);
        }
        0x229E => {
            o.add_stroke_rect(180.0, 200.0, 1020.0, 1040.0, s * 0.76);
            o.add_stroke_segment(340.0, cy, 860.0, cy, s * 0.76);
            o.add_stroke_segment(cx, 360.0, cx, 880.0, s * 0.76);
        }
        0x26A0 => {
            o.add_stroke_polyline(
                &[(cx, 1080.0), (140.0, 180.0), (1060.0, 180.0)],
                s * 0.82,
                true,
            );
            o.add_stroke_segment(cx, 780.0, cx, 460.0, s * 0.78);
            o.add_circle(cx, 310.0, s * 0.45, true);
        }
        0x26A1 => {
            o.add_polygon(
                &[
                    (700.0, 1140.0),
                    (280.0, 600.0),
                    (600.0, 600.0),
                    (460.0, 120.0),
                    (920.0, 700.0),
                    (600.0, 700.0),
                ],
                true,
            );
        }
        0x2713 => o.add_stroke_polyline_flat(
            &[(180.0, 620.0), (470.0, 280.0), (1020.0, 1040.0)],
            s * 0.96,
        ),
        0x2717 | 0x2716 => {
            o.add_stroke_segment(240.0, 260.0, 960.0, 980.0, s * 0.96);
            o.add_stroke_segment(960.0, 260.0, 240.0, 980.0, s * 0.96);
        }
        0x27F3 => {
            o.add_stroke_arc_flat(
                cx,
                640.0,
                430.0,
                430.0,
                0.4,
                2.0 * std::f64::consts::PI - 0.6,
                s * 0.86,
                20,
            );
            o.add_stroke_polyline_flat(
                &[(835.0, 1050.0), (1010.0, 815.0), (745.0, 755.0)],
                s * 0.76,
            );
        }
        0x2297 => {
            o.add_ring(cx, cy, 430.0, 430.0 - s * 0.78);
            o.add_stroke_segment(330.0, 350.0, 870.0, 890.0, s * 0.74);
            o.add_stroke_segment(870.0, 350.0, 330.0, 890.0, s * 0.74);
        }
        0x2298 => {
            o.add_ring(cx, cy, 430.0, 430.0 - s * 0.78);
            o.add_stroke_segment(310.0, 330.0, 890.0, 910.0, s * 0.78);
        }
        0x231B => {
            o.add_stroke_polyline(
                &[
                    (260.0, 1080.0),
                    (940.0, 1080.0),
                    (260.0, 180.0),
                    (940.0, 180.0),
                ],
                s * 0.82,
                true,
            );
        }
        0x25F7 | 0x25F4 => {
            o.add_ring(cx, cy, 420.0, 420.0 - s * 0.78);
            o.add_stroke_segment(cx, cy, cx, cy + 280.0, s * 0.76);
            o.add_stroke_segment(cx, cy, cx + 240.0, cy, s * 0.76);
        }
        0x26B7 => {
            o.add_ring(380.0, cy, 220.0, (220.0 - s * 0.72).max(24.0));
            o.add_stroke_segment(590.0, cy, 1040.0, cy, s * 0.80);
            o.add_stroke_segment(880.0, cy, 880.0, cy - 220.0, s * 0.76);
        }
        0x00A7 => {
            o.add_stroke_arc_flat(
                cx,
                1135.0,
                265.0,
                250.0,
                0.35,
                std::f64::consts::PI * 1.42,
                s * 0.78,
                14,
            );
            o.add_squircle_ring(cx, 675.0, 275.0, 260.0, v * 0.72, h * 0.68, 0.24);
            o.add_stroke_arc_flat(
                cx,
                215.0,
                265.0,
                250.0,
                std::f64::consts::PI + 0.35,
                std::f64::consts::PI * 2.42,
                s * 0.78,
                14,
            );
        }
        0x00B7 => o.add_circle(cx, cy, s * 0.78, true),
        _ => o.add_stroke_rect(220.0, 240.0, 980.0, 1000.0, s * 0.72),
    }
    o
}

/// Draws full-cell Box Drawing characters (`U+2500..=U+257F`) with seamless edge alignment.
fn draw_box_char(cp: u32, weight: FontWeight) -> GlyphOutline {
    let mut o = GlyphOutline::empty();
    let w_cell = f64::from(MONO_ADVANCE);
    let y0 = f64::from(DESCENDER);
    let y1 = f64::from(ASCENDER);
    let cx = w_cell * 0.5;
    let cy = (y0 + y1) * 0.5;
    let light = match weight {
        FontWeight::Regular => 108.0,
        FontWeight::Bold => 148.0,
    };
    let heavy = light * 1.85;

    let add_h = |o: &mut GlyphOutline, x_start: f64, x_end: f64, t: f64, y_off: f64| {
        o.add_rect(
            x_start,
            cy + y_off - t * 0.5,
            x_end,
            cy + y_off + t * 0.5,
            true,
        );
    };
    let add_v = |o: &mut GlyphOutline, y_start: f64, y_end: f64, t: f64, x_off: f64| {
        o.add_rect(
            cx + x_off - t * 0.5,
            y_start,
            cx + x_off + t * 0.5,
            y_end,
            true,
        );
    };

    // Arms encoding: (left, right, up, down) where 0=none, 1=light, 2=heavy, 3=double.
    let arms: Option<(u8, u8, u8, u8)> = match cp {
        0x2500 => Some((1, 1, 0, 0)),
        0x2501 => Some((2, 2, 0, 0)),
        0x2502 => Some((0, 0, 1, 1)),
        0x2503 => Some((0, 0, 2, 2)),
        0x250C => Some((0, 1, 0, 1)),
        0x250D => Some((0, 2, 0, 1)),
        0x250E => Some((0, 1, 0, 2)),
        0x250F => Some((0, 2, 0, 2)),
        0x2510 => Some((1, 0, 0, 1)),
        0x2511 => Some((2, 0, 0, 1)),
        0x2512 => Some((1, 0, 0, 2)),
        0x2513 => Some((2, 0, 0, 2)),
        0x2514 => Some((0, 1, 1, 0)),
        0x2515 => Some((0, 2, 1, 0)),
        0x2516 => Some((0, 1, 2, 0)),
        0x2517 => Some((0, 2, 2, 0)),
        0x2518 => Some((1, 0, 1, 0)),
        0x2519 => Some((2, 0, 1, 0)),
        0x251A => Some((1, 0, 2, 0)),
        0x251B => Some((2, 0, 2, 0)),
        0x251C => Some((0, 1, 1, 1)),
        0x2520 => Some((0, 1, 2, 2)),
        0x2523 => Some((0, 2, 2, 2)),
        0x2524 => Some((1, 0, 1, 1)),
        0x2528 => Some((1, 0, 2, 2)),
        0x252B => Some((2, 0, 2, 2)),
        0x252C => Some((1, 1, 0, 1)),
        0x252F => Some((2, 2, 0, 1)),
        0x2533 => Some((2, 2, 0, 2)),
        0x2534 => Some((1, 1, 1, 0)),
        0x2537 => Some((2, 2, 1, 0)),
        0x253B => Some((2, 2, 2, 0)),
        0x253C => Some((1, 1, 1, 1)),
        0x254B => Some((2, 2, 2, 2)),
        0x2550 => Some((3, 3, 0, 0)),
        0x2551 => Some((0, 0, 3, 3)),
        0x2554 => Some((0, 3, 0, 3)),
        0x2557 => Some((3, 0, 0, 3)),
        0x255A => Some((0, 3, 3, 0)),
        0x255D => Some((3, 0, 3, 0)),
        0x2560 => Some((0, 3, 3, 3)),
        0x2563 => Some((3, 0, 3, 3)),
        0x2566 => Some((3, 3, 0, 3)),
        0x2569 => Some((3, 3, 3, 0)),
        0x256C => Some((3, 3, 3, 3)),
        0x2574 => Some((1, 0, 0, 0)),
        0x2575 => Some((0, 0, 1, 0)),
        0x2576 => Some((0, 1, 0, 0)),
        0x2577 => Some((0, 0, 0, 1)),
        0x2578 => Some((2, 0, 0, 0)),
        0x2579 => Some((0, 0, 2, 0)),
        0x257A => Some((0, 2, 0, 0)),
        0x257B => Some((0, 0, 0, 2)),
        0x257C => Some((1, 2, 0, 0)),
        0x257D => Some((0, 0, 1, 2)),
        0x257E => Some((2, 1, 0, 0)),
        0x257F => Some((0, 0, 2, 1)),
        _ => None,
    };

    if let Some((l, r, u, d)) = arms {
        const BLEED_X: f64 = 16.0;
        const BLEED_Y: f64 = 12.0;
        let gap = light * 1.45;
        let dbl_t = light * 0.85;
        let dbl_half = dbl_t * 0.5;
        let thick = |k: u8| if k == 2 { heavy } else { light };
        if l == r && l > 0 && u == 0 && d == 0 {
            if l == 3 {
                add_h(&mut o, -BLEED_X, w_cell + BLEED_X, dbl_t, gap);
                add_h(&mut o, -BLEED_X, w_cell + BLEED_X, dbl_t, -gap);
            } else {
                add_h(&mut o, -BLEED_X, w_cell + BLEED_X, thick(l), 0.0);
            }
            return o;
        }
        if u == d && u > 0 && l == 0 && r == 0 {
            if u == 3 {
                add_v(&mut o, y0 - BLEED_Y, y1 + BLEED_Y, dbl_t, -gap);
                add_v(&mut o, y0 - BLEED_Y, y1 + BLEED_Y, dbl_t, gap);
            } else {
                add_v(&mut o, y0 - BLEED_Y, y1 + BLEED_Y, thick(u), 0.0);
            }
            return o;
        }
        if l == 3 {
            let x_end_up = if u == 3 {
                cx - gap + dbl_half
            } else if r == 3 {
                cx
            } else if d == 3 {
                cx + gap + dbl_half
            } else {
                cx + thick(u.max(d)) * 0.5
            };
            let x_end_dn = if d == 3 {
                cx - gap + dbl_half
            } else if r == 3 {
                cx
            } else if u == 3 {
                cx + gap + dbl_half
            } else {
                cx + thick(u.max(d)) * 0.5
            };
            add_h(&mut o, -BLEED_X, x_end_up, dbl_t, gap);
            add_h(&mut o, -BLEED_X, x_end_dn, dbl_t, -gap);
        } else if l > 0 {
            let x_end = if u == 3 || d == 3 {
                cx + gap + dbl_half
            } else {
                cx + thick(u.max(d)) * 0.5
            };
            add_h(&mut o, -BLEED_X, x_end, thick(l), 0.0);
        }
        if r == 3 {
            let x_start_up = if u == 3 {
                cx + gap - dbl_half
            } else if l == 3 {
                cx
            } else if d == 3 {
                cx - gap - dbl_half
            } else {
                cx - thick(u.max(d)) * 0.5
            };
            let x_start_dn = if d == 3 {
                cx + gap - dbl_half
            } else if l == 3 {
                cx
            } else if u == 3 {
                cx - gap - dbl_half
            } else {
                cx - thick(u.max(d)) * 0.5
            };
            add_h(&mut o, x_start_up, w_cell + BLEED_X, dbl_t, gap);
            add_h(&mut o, x_start_dn, w_cell + BLEED_X, dbl_t, -gap);
        } else if r > 0 {
            let x_start = if u == 3 || d == 3 {
                cx - gap - dbl_half
            } else {
                cx - thick(u.max(d)) * 0.5
            };
            add_h(&mut o, x_start, w_cell + BLEED_X, thick(r), 0.0);
        }
        if u == 3 {
            let y_start_l = if l == 3 {
                cy + gap - dbl_half
            } else if d == 3 {
                cy
            } else if r == 3 {
                cy - gap - dbl_half
            } else {
                cy - thick(l.max(r)) * 0.5
            };
            let y_start_r = if r == 3 {
                cy + gap - dbl_half
            } else if d == 3 {
                cy
            } else if l == 3 {
                cy - gap - dbl_half
            } else {
                cy - thick(l.max(r)) * 0.5
            };
            add_v(&mut o, y_start_l, y1 + BLEED_Y, dbl_t, -gap);
            add_v(&mut o, y_start_r, y1 + BLEED_Y, dbl_t, gap);
        } else if u > 0 {
            let y_start = if l == 3 || r == 3 {
                cy - gap - dbl_half
            } else {
                cy - thick(l.max(r)) * 0.5
            };
            add_v(&mut o, y_start, y1 + BLEED_Y, thick(u), 0.0);
        }
        if d == 3 {
            let y_end_l = if l == 3 {
                cy - gap + dbl_half
            } else if u == 3 {
                cy
            } else if r == 3 {
                cy + gap + dbl_half
            } else {
                cy + thick(l.max(r)) * 0.5
            };
            let y_end_r = if r == 3 {
                cy - gap + dbl_half
            } else if u == 3 {
                cy
            } else if l == 3 {
                cy + gap + dbl_half
            } else {
                cy + thick(l.max(r)) * 0.5
            };
            add_v(&mut o, y0 - BLEED_Y, y_end_l, dbl_t, -gap);
            add_v(&mut o, y0 - BLEED_Y, y_end_r, dbl_t, gap);
        } else if d > 0 {
            let y_end = if l == 3 || r == 3 {
                cy + gap + dbl_half
            } else {
                cy + thick(l.max(r)) * 0.5
            };
            add_v(&mut o, y0 - BLEED_Y, y_end, thick(d), 0.0);
        }
        return o;
    }

    // Rounded corners U+256D..=U+2570 with flat-cut quadratic-Bezier quarter-arcs and seam-bleed stems.
    const BLEED_X: f64 = 16.0;
    const BLEED_Y: f64 = 12.0;
    match cp {
        0x256D => {
            o.add_optical_arc_flat(
                cx + 320.0,
                cy - 320.0,
                320.0,
                320.0,
                std::f64::consts::FRAC_PI_2,
                std::f64::consts::PI,
                light,
                light,
            );
            add_h(&mut o, cx + 320.0, w_cell + BLEED_X, light, 0.0);
            add_v(&mut o, y0 - BLEED_Y, cy - 320.0, light, 0.0);
        }
        0x256E => {
            o.add_optical_arc_flat(
                cx - 320.0,
                cy - 320.0,
                320.0,
                320.0,
                0.0,
                std::f64::consts::FRAC_PI_2,
                light,
                light,
            );
            add_h(&mut o, -BLEED_X, cx - 320.0, light, 0.0);
            add_v(&mut o, y0 - BLEED_Y, cy - 320.0, light, 0.0);
        }
        0x256F => {
            o.add_optical_arc_flat(
                cx - 320.0,
                cy + 320.0,
                320.0,
                320.0,
                -std::f64::consts::FRAC_PI_2,
                0.0,
                light,
                light,
            );
            add_h(&mut o, -BLEED_X, cx - 320.0, light, 0.0);
            add_v(&mut o, cy + 320.0, y1 + BLEED_Y, light, 0.0);
        }
        0x2570 => {
            o.add_optical_arc_flat(
                cx + 320.0,
                cy + 320.0,
                320.0,
                320.0,
                std::f64::consts::PI,
                std::f64::consts::PI * 1.5,
                light,
                light,
            );
            add_h(&mut o, cx + 320.0, w_cell + BLEED_X, light, 0.0);
            add_v(&mut o, cy + 320.0, y1 + BLEED_Y, light, 0.0);
        }
        // Diagonals U+2571..=U+2573 (box-clipped strictly to bleed bounds)
        0x2571..=0x2573 => {
            let lx = -BLEED_X;
            let rx = w_cell + BLEED_X;
            let by = y0 - BLEED_Y;
            let ty = y1 + BLEED_Y;
            let span_x = rx - lx;
            let span_y = ty - by;
            let diag_len = (span_x * span_x + span_y * span_y).sqrt();
            let hw = light * 0.5;
            let hx = hw * diag_len / span_y;
            let hy = hw * diag_len / span_x;
            if cp == 0x2571 || cp == 0x2573 {
                o.add_polygon(
                    &[
                        (lx, by),
                        (lx + hx, by),
                        (rx, ty - hy),
                        (rx, ty),
                        (rx - hx, ty),
                        (lx, by + hy),
                    ],
                    true,
                );
            }
            if cp == 0x2572 || cp == 0x2573 {
                o.add_polygon(
                    &[
                        (lx, ty),
                        (lx + hx, ty),
                        (rx, by + hy),
                        (rx, by),
                        (rx - hx, by),
                        (lx, ty - hy),
                    ],
                    true,
                );
            }
        }
        // Dashed / mixed variants cleanly synthesize continuous or dashed lines.
        _ => {
            if (0x2504..=0x250B).contains(&cp) {
                if cp.is_multiple_of(2) {
                    add_h(&mut o, 0.0, 340.0, light, 0.0);
                    add_h(&mut o, 460.0, 760.0, light, 0.0);
                    add_h(&mut o, 880.0, w_cell, light, 0.0);
                } else {
                    add_v(&mut o, y0, y0 + 500.0, light, 0.0);
                    add_v(&mut o, y0 + 750.0, y0 + 1250.0, light, 0.0);
                    add_v(&mut o, y0 + 1500.0, y1, light, 0.0);
                }
            } else {
                add_h(&mut o, 0.0, w_cell, light, 0.0);
                add_v(&mut o, y0, y1, light, 0.0);
            }
        }
    }
    o
}

/// Draws full-cell Block Elements (`U+2580..=U+259F`) with calibrated seam bleed.
fn draw_block_char(cp: u32) -> GlyphOutline {
    const BLEED_X: f64 = 16.0;
    const BLEED_Y: f64 = 12.0;
    let mut o = GlyphOutline::empty();
    let w = f64::from(MONO_ADVANCE);
    let y0 = f64::from(DESCENDER);
    let y1 = f64::from(ASCENDER);
    let h = y1 - y0;
    let mut add_bled = |x0: f64, by: f64, x1: f64, ty: f64| {
        let lx = if x0 <= 0.5 { x0 - BLEED_X } else { x0 };
        let rx = if x1 >= w - 0.5 { x1 + BLEED_X } else { x1 };
        let b = if by <= y0 + 0.5 { by - BLEED_Y } else { by };
        let t = if ty >= y1 - 0.5 { ty + BLEED_Y } else { ty };
        o.add_rect(lx, b, rx, t, true);
    };
    match cp {
        0x2580 => add_bled(0.0, y0 + h * 0.5, w, y1),
        0x2581..=0x2588 => {
            let eighths = f64::from(cp - 0x2580);
            add_bled(0.0, y0, w, y0 + h * (eighths / 8.0));
        }
        0x2589..=0x258F => {
            let eighths = f64::from(0x2590 - cp);
            add_bled(0.0, y0, w * (eighths / 8.0), y1);
        }
        0x2590 => add_bled(w * 0.5, y0, w, y1),
        0x2591..=0x2593 => {
            let density = match cp {
                0x2591 => 2,
                0x2592 => 3,
                _ => 4,
            };
            let cell = 240.0;
            let dot = 60.0 + f64::from(density) * 28.0;
            let mut y = y0;
            let mut row = 0usize;
            while y < y1 - 20.0 {
                let mut x = if row.is_multiple_of(2) {
                    0.0
                } else {
                    cell * 0.5
                };
                while x < w - 20.0 {
                    o.add_rect(x, y, (x + dot).min(w), (y + dot).min(y1), true);
                    x += cell;
                }
                y += cell;
                row += 1;
            }
        }
        0x2594 => add_bled(0.0, y1 - h / 8.0, w, y1),
        0x2595 => add_bled(w - w / 8.0, y0, w, y1),
        0x2596 => add_bled(0.0, y0, w * 0.5, y0 + h * 0.5),
        0x2597 => add_bled(w * 0.5, y0, w, y0 + h * 0.5),
        0x2598 => add_bled(0.0, y0 + h * 0.5, w * 0.5, y1),
        0x2599 => {
            add_bled(0.0, y0, w * 0.5, y1);
            add_bled(w * 0.5, y0, w, y0 + h * 0.5);
        }
        0x259A => {
            add_bled(0.0, y0 + h * 0.5, w * 0.5, y1);
            add_bled(w * 0.5, y0, w, y0 + h * 0.5);
        }
        0x259B => {
            add_bled(0.0, y0 + h * 0.5, w, y1);
            add_bled(0.0, y0, w * 0.5, y0 + h * 0.5);
        }
        0x259C => {
            add_bled(0.0, y0 + h * 0.5, w, y1);
            add_bled(w * 0.5, y0, w, y0 + h * 0.5);
        }
        0x259D => add_bled(w * 0.5, y0 + h * 0.5, w, y1),
        0x259E => {
            add_bled(w * 0.5, y0 + h * 0.5, w, y1);
            add_bled(0.0, y0, w * 0.5, y0 + h * 0.5);
        }
        0x259F => {
            add_bled(w * 0.5, y0, w, y1);
            add_bled(0.0, y0, w * 0.5, y0 + h * 0.5);
        }
        _ => add_bled(0.0, y0, w, y1),
    }
    o
}
