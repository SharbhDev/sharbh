//! Natural-width Proportional UI-Sans punctuation masters (all 32 ASCII symbols).

use std::f64::consts::PI;

use super::SansMetrics;
use crate::masters::geom::{
    SQUIRCLE_K, circle_contour, hcap_seg_contour, open_bowl_contour, rect_contour,
    superellipse_contour,
};
use crate::masters::{MasterGlyph, punct};

/// Natural proportional advance width for printable ASCII punctuation in UI-Sans.
#[must_use]
pub const fn punct_advance(ch: char) -> f64 {
    match ch {
        '.' | ',' | ':' | ';' | '!' | '\'' | '`' | '|' => 520.0,
        '(' | ')' | '[' | ']' => 660.0,
        '{' | '}' => 740.0,
        '"' => 760.0,
        '/' | '\\' | '-' => 780.0,
        '<' | '>' | '=' | '+' | '~' | '^' | '?' | '_' | '*' => 1040.0,
        '$' => 1140.0,
        '#' => 1228.0,
        '&' => 1320.0,
        '%' => 1520.0,
        '@' => 1640.0,
        _ => 960.0,
    }
}

/// Builds the point-compatible Proportional UI-Sans master for one ASCII punctuation glyph.
#[must_use]
pub fn build_punct(ch: char, m: SansMetrics) -> MasterGlyph {
    let w = punct_advance(ch);
    let frame = m.as_frame(w);
    // Delegate shared shapes parameterized by `frame.adv = w`; handle narrow/wide specials directly.
    match ch {
        '%' => {
            let r_o = 296.0;
            let ring_w = (m.v * 0.58).min(148.0);
            let r_i = (r_o - ring_w).max(146.0);
            let lx = 368.0;
            let rx = w - 368.0;
            MasterGlyph {
                contours: vec![
                    circle_contour(lx, m.cap - r_o, r_o, true),
                    circle_contour(lx, m.cap - r_o, r_i, false),
                    circle_contour(rx, r_o, r_o, true),
                    circle_contour(rx, r_o, r_i, false),
                    hcap_seg_contour(330.0, 0.0, w - 330.0, m.cap, m.d * 0.72),
                ],
                advance: w as u16,
            }
        }
        '@' => {
            let cx = w * 0.5;
            let cy = (m.cap + m.desc * 0.45) * 0.5;
            let rx_o = w * 0.5 - 88.0;
            let ry_o = (m.cap - m.desc * 0.45) * 0.5;
            let rv = (m.v * 0.54).min(144.0);
            let rh = (m.h * 0.54).min(128.0);
            let outer = open_bowl_contour(
                cx,
                cy,
                rx_o,
                ry_o,
                rx_o - rv,
                ry_o - rh,
                -0.45,
                2.0 * PI - 0.85,
                6,
            );
            let irx_o = (rx_o - rv - 118.0).max(260.0);
            let iry_o = (ry_o - rh - 118.0).max(280.0);
            let iv = (m.v * 0.58).min(156.0);
            let ih = (m.h * 0.58).min(138.0);
            MasterGlyph {
                contours: vec![
                    outer,
                    superellipse_contour(cx, cy, irx_o, iry_o, SQUIRCLE_K, true),
                    superellipse_contour(
                        cx,
                        cy,
                        (irx_o - iv).max(120.0),
                        (iry_o - ih).max(130.0),
                        0.55,
                        false,
                    ),
                ],
                advance: w as u16,
            }
        }
        '#' => punct::build_punct('#', m.as_frame(1228.0)),
        '"' => {
            let cx = w * 0.5;
            let qw = (m.v * 0.72).min(196.0);
            let gap = 96.0;
            MasterGlyph {
                contours: vec![
                    rect_contour(
                        cx - gap * 0.5 - qw,
                        m.cap - 520.0,
                        cx - gap * 0.5,
                        m.cap,
                        true,
                    ),
                    rect_contour(
                        cx + gap * 0.5,
                        m.cap - 520.0,
                        cx + gap * 0.5 + qw,
                        m.cap,
                        true,
                    ),
                ],
                advance: w as u16,
            }
        }
        '-' => MasterGlyph {
            contours: vec![rect_contour(
                100.0,
                m.xh * 0.58 - m.h * 0.48,
                w - 100.0,
                m.xh * 0.58 + m.h * 0.48,
                true,
            )],
            advance: w as u16,
        },
        _ => punct::build_punct(ch, frame),
    }
}
