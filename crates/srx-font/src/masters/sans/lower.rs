//! Declarative zero-overlap, point-compatible Proportional UI-Sans masters for `'a'..='z'`,
//! with true cursive italic forms for `a, e, f, g, i, j, k, l, r, y`.

use std::f64::consts::PI;

use super::SansMetrics;
use crate::masters::geom::{
    SQUIRCLE_K, arch_stem_contour, circle_contour, diagonal_cross_contour, line_intersect,
    open_bowl_contour, poly_contour, push_ellipse_arc, rect_contour, s_curve_contour,
    superellipse_contour, u_bowl_contour,
};
use crate::masters::{MasterContour, MasterGlyph};
use crate::outline::PathCmd;

/// Proportional neo-grotesque advance width for lowercase `'a'..='z'`.
#[must_use]
pub const fn lower_advance(ch: char) -> f64 {
    match ch {
        'i' | 'l' => 480.0,
        'j' => 500.0,
        'f' => 680.0,
        'r' => 700.0,
        't' => 740.0,
        's' | 'z' => 1000.0,
        'c' => 1020.0,
        'v' | 'x' | 'y' => 1040.0,
        'k' => 1060.0,
        'a' => 1080.0,
        'e' => 1100.0,
        'n' | 'h' | 'u' => 1120.0,
        'b' | 'd' | 'g' | 'o' | 'p' | 'q' => 1140.0,
        'w' => 1480.0,
        'm' => 1600.0,
        _ => 1100.0,
    }
}

/// Builds the point-compatible Proportional UI-Sans master for one lowercase letter `'a'..='z'`.
#[must_use]
pub fn build_lower(ch: char, m: SansMetrics, cursive: bool) -> MasterGlyph {
    let w = lower_advance(ch);
    let cap = m.cap;
    let xh = m.xh;
    let desc = m.desc;
    let v = m.v;
    let h = m.h;
    let d = m.d;
    let ov = m.ov;
    let trap = m.trap;
    let cx = w * 0.5;
    let pad = 98.0;
    let rpad = 78.0;

    let contours = match (ch, cursive) {
        ('a', false) => lower_a_double(rpad, w - pad, xh, v, h, ov),
        ('a', true) => lower_a_cursive(rpad, w - pad, xh, v, h, ov),
        ('b', _) => lower_b(pad, w - rpad, cap, xh, v, h, ov),
        ('c', _) => vec![open_bowl_contour(
            cx + 18.0,
            xh * 0.5,
            w * 0.5 - rpad + 8.0,
            xh * 0.5 + ov,
            (w * 0.5 - rpad + 8.0 - v * 0.96).max(120.0),
            (xh * 0.5 + ov - h * 0.96).max(120.0),
            0.58,
            2.0 * PI - 0.58,
            6,
        )],
        ('d', _) => lower_d(rpad, w - pad, cap, xh, v, h, ov),
        ('e', _) => lower_e(rpad, w - rpad, xh, v, h, ov),
        ('f', false) => lower_f_upright(cx, cap, xh, v, h, ov),
        ('f', true) => lower_f_cursive(cx, cap, xh, desc, v, h, ov),
        ('g', _) => lower_g_single(rpad, w - pad, xh, desc, v, h, ov),
        ('h', _) => lower_h(pad, w - pad, cap, xh, v, h, trap),
        // Clean neo-grotesque 'i' / 'l' (no coding slab serifs in upright UI-Sans).
        ('i', false) => {
            let sx0 = cx - v * 0.5;
            let dot_cy = (xh + 220.0 + m.dot_r).min(1480.0 - m.dot_r);
            vec![
                rect_contour(sx0, 0.0, sx0 + v, xh, true),
                circle_contour(cx, dot_cy, m.dot_r, true),
            ]
        }
        ('i', true) => lower_i_cursive(cx, xh, v, h, m.dot_r),
        ('j', _) => lower_j(cx, xh, desc, v, h, m.dot_r),
        ('k', false) => lower_k(pad, w - 68.0, cap, xh, v, d, false),
        ('k', true) => lower_k(pad, w - 68.0, cap, xh, v, d, true),
        ('l', false) => vec![rect_contour(cx - v * 0.5, 0.0, cx + v * 0.5, cap, true)],
        ('l', true) => lower_l_cursive(cx, cap, v, h),
        ('m', _) => lower_m(w, xh, v, h, trap),
        ('n', _) => vec![arch_stem_contour(pad, 0.0, xh, w - pad, 0.0, v, h, trap)],
        ('o', _) => {
            let rx_o = w * 0.5 - rpad;
            let ry_o = xh * 0.5 + ov;
            vec![
                superellipse_contour(cx, xh * 0.5, rx_o, ry_o, SQUIRCLE_K, true),
                superellipse_contour(
                    cx,
                    xh * 0.5,
                    (rx_o - v * 0.98).max(110.0),
                    (ry_o - h * 0.98).max(110.0),
                    0.56,
                    false,
                ),
            ]
        }
        ('p', _) => lower_p(pad, w - rpad, xh, desc, v, h, ov),
        ('q', _) => lower_q(rpad, w - pad, xh, desc, v, h, ov),
        ('r', false) => lower_r_upright(pad, w - 58.0, xh, v, h, trap),
        ('r', true) => lower_r_cursive(pad, w - 42.0, xh, v, h, trap),
        ('s', _) => vec![s_curve_contour(
            cx,
            -ov,
            xh + ov,
            w * 0.5 - rpad - 20.0,
            w * 0.5 - rpad + 4.0,
            v * 0.96,
            h * 0.94,
            0.38,
            0.40,
        )],
        ('t', _) => lower_t(cx, w, cap, xh, v, h, ov),
        ('u', _) => vec![u_bowl_contour(pad, w - pad, -ov, xh, v, h)],
        ('v', _) => lower_v(w, xh, d),
        ('w', _) => lower_w(w, xh, d),
        ('x', _) => vec![diagonal_cross_contour(64.0, 0.0, w - 64.0, xh, d * 1.08)],
        ('y', false) => lower_y_upright(w, xh, desc, d),
        ('y', true) => lower_y_cursive(w, xh, desc, v, h, ov),
        ('z', _) => lower_z(82.0, w - 82.0, xh, h, d),
        _ => vec![rect_contour(pad, 0.0, w - pad, xh, true)],
    };

    MasterGlyph {
        contours,
        advance: w as u16,
    }
}

fn lower_h(x0: f64, x1: f64, cap: f64, xh: f64, v: f64, h: f64, trap: f64) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let leg_x0 = x1 - v;
    let outer_ry = 330.0;
    let inner_rx = ((leg_x0 - sx1) * 0.50).max(24.0);
    let inner_ry = (outer_ry - h * 0.96).max(60.0);
    let inner_top = xh - h * 0.94;
    let inner_shoulder_y = inner_top - inner_ry;
    let outer_shoulder_y = xh - outer_ry;
    let crotch_y = (inner_shoulder_y - trap * 0.85).max(160.0);
    let outer_mid_x = sx1 + (x1 - sx1) * 0.42;
    let inner_mid_x = sx1 + inner_rx;
    let k = 0.58;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(x0, 0.0),
            PathCmd::Line(x0, cap),
            PathCmd::Line(sx1, cap),
            PathCmd::Line(sx1, xh - h * 0.72),
            PathCmd::Cubic(
                sx1 + (outer_mid_x - sx1) * 0.38,
                xh + 14.0,
                outer_mid_x - (outer_mid_x - sx1) * 0.10,
                xh + 24.0,
                outer_mid_x,
                xh + 24.0,
            ),
            PathCmd::Cubic(
                outer_mid_x + (x1 - outer_mid_x) * k,
                xh + 24.0,
                x1,
                outer_shoulder_y + outer_ry * k,
                x1,
                outer_shoulder_y,
            ),
            PathCmd::Line(x1, 0.0),
            PathCmd::Line(leg_x0, 0.0),
            PathCmd::Line(leg_x0, inner_shoulder_y),
            PathCmd::Cubic(
                leg_x0,
                inner_shoulder_y + inner_ry * k,
                inner_mid_x + inner_rx * k,
                inner_top,
                inner_mid_x,
                inner_top,
            ),
            PathCmd::Cubic(
                inner_mid_x - inner_rx * 0.55,
                inner_top,
                sx1 + 6.0,
                inner_shoulder_y + inner_ry * 0.45,
                sx1,
                crotch_y,
            ),
            PathCmd::Line(sx1, 0.0),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_a_double(x0: f64, x1: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let stem_x0 = x1 - v;
    let cx = (x0 + x1) * 0.5;
    let top_y = xh + ov;
    let bot_y = -ov;
    let bowl_top = xh * 0.59 + h * 0.28;
    let bowl_top_in = bowl_top - (h * 0.80).min(190.0);
    let bowl_rx_out = (x1 - x0) * 0.5;
    let bowl_cy = (bot_y + bowl_top) * 0.5;
    let top_hook_l = x0 + 32.0;
    let k = 0.56;
    let cmds = vec![
        PathCmd::Move(top_hook_l, xh * 0.72),
        PathCmd::Cubic(
            top_hook_l,
            top_y - 40.0,
            cx - bowl_rx_out * 0.42,
            top_y,
            cx,
            top_y,
        ),
        PathCmd::Cubic(
            cx + bowl_rx_out * k,
            top_y,
            x1,
            xh * 0.70 + 170.0,
            x1,
            xh * 0.62,
        ),
        PathCmd::Line(x1, 0.0),
        PathCmd::Line(stem_x0, 0.0),
        PathCmd::Line(stem_x0, 72.0),
        PathCmd::Cubic(
            stem_x0 - 80.0,
            bot_y,
            cx - bowl_rx_out * 0.55,
            bot_y,
            x0,
            bowl_cy,
        ),
        PathCmd::Cubic(
            x0,
            bowl_top - 20.0,
            cx - bowl_rx_out * 0.35,
            bowl_top,
            stem_x0,
            bowl_top,
        ),
        PathCmd::Line(stem_x0, xh * 0.66),
        PathCmd::Cubic(
            stem_x0,
            top_y - h * 0.90,
            cx - 30.0,
            top_y - h * 0.90,
            top_hook_l + v * 0.94,
            xh * 0.72,
        ),
        PathCmd::Close,
    ];
    let ix_l = x0 + v * 0.96;
    let ix_r = stem_x0 - 14.0;
    let iy_b = bot_y + h * 0.92;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        (iy_b + bowl_top_in) * 0.5,
        ((ix_r - ix_l) * 0.5).max(32.0),
        ((bowl_top_in - iy_b) * 0.5).max(32.0),
        0.56,
        false,
    );
    vec![
        MasterContour {
            cmds,
            clockwise: true,
        },
        inner,
    ]
}

fn lower_a_cursive(x0: f64, x1: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let stem_x0 = x1 - v - 32.0;
    let cx = (x0 + stem_x0 + v) * 0.5;
    let cy = xh * 0.5;
    let rx_o = (stem_x0 + v - x0) * 0.5;
    let ry_o = xh * 0.5 + ov;
    let k = 0.58;
    let tail_r = x1 + 40.0;
    let outer = MasterContour {
        cmds: vec![
            PathCmd::Move(x0, cy),
            PathCmd::Cubic(x0, cy + ry_o * k, cx - rx_o * k, cy + ry_o, cx, cy + ry_o),
            PathCmd::Cubic(
                cx + rx_o * 0.44,
                cy + ry_o,
                stem_x0 - 40.0,
                xh - 50.0,
                stem_x0,
                xh * 0.82,
            ),
            PathCmd::Line(stem_x0, xh),
            PathCmd::Line(stem_x0 + v, xh),
            PathCmd::Line(stem_x0 + v, 140.0),
            PathCmd::Cubic(stem_x0 + v, 90.0, tail_r - 20.0, 90.0, tail_r, 120.0),
            PathCmd::Line(tail_r, 0.0),
            PathCmd::Cubic(stem_x0 + v * 0.65, -ov, stem_x0, 26.0, stem_x0, 110.0),
            PathCmd::Cubic(stem_x0 - 24.0, -ov, cx + rx_o * k, -ov, cx, -ov),
            PathCmd::Cubic(cx - rx_o * k, -ov, x0, cy - ry_o * k, x0, cy),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let ix_l = x0 + v * 0.94;
    let ix_r = stem_x0 - 8.0;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        cy,
        ((ix_r - ix_l) * 0.5).max(36.0),
        (ry_o - h * 0.96).max(60.0),
        0.56,
        false,
    );
    vec![outer, inner]
}

fn lower_b(x0: f64, x1: f64, cap: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let cy = xh * 0.5;
    let ry_o = xh * 0.5 + ov;
    let bow_cx = (sx1 + x1) * 0.5 - 30.0;
    let rx_o = (x1 - bow_cx).max(160.0);
    let k = 0.58;
    let outer = MasterContour {
        cmds: vec![
            PathCmd::Move(x0, 0.0),
            PathCmd::Line(x0, cap),
            PathCmd::Line(sx1, cap),
            PathCmd::Line(sx1, xh - 70.0),
            PathCmd::Cubic(
                sx1 + 40.0,
                cy + ry_o,
                bow_cx - rx_o * 0.35,
                cy + ry_o,
                bow_cx,
                cy + ry_o,
            ),
            PathCmd::Cubic(bow_cx + rx_o * k, cy + ry_o, x1, cy + ry_o * k, x1, cy),
            PathCmd::Cubic(
                x1,
                cy - ry_o * k,
                bow_cx + rx_o * k,
                cy - ry_o,
                bow_cx,
                cy - ry_o,
            ),
            PathCmd::Cubic(bow_cx - rx_o * 0.35, cy - ry_o, sx1 + 40.0, 20.0, sx1, 68.0),
            PathCmd::Line(sx1, 0.0),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let ix_l = sx1 + 6.0;
    let ix_r = x1 - v * 0.96;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        cy,
        ((ix_r - ix_l) * 0.5).max(36.0),
        (ry_o - h * 0.96).max(60.0),
        0.56,
        false,
    );
    vec![outer, inner]
}

fn lower_d(x0: f64, x1: f64, cap: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let sx0 = x1 - v;
    let cy = xh * 0.5;
    let ry_o = xh * 0.5 + ov;
    let bow_cx = (x0 + sx0) * 0.5 + 30.0;
    let rx_o = (bow_cx - x0).max(160.0);
    let k = 0.58;
    let outer = MasterContour {
        cmds: vec![
            PathCmd::Move(x0, cy),
            PathCmd::Cubic(
                x0,
                cy + ry_o * k,
                bow_cx - rx_o * k,
                cy + ry_o,
                bow_cx,
                cy + ry_o,
            ),
            PathCmd::Cubic(
                bow_cx + rx_o * 0.35,
                cy + ry_o,
                sx0 - 40.0,
                xh - 20.0,
                sx0,
                xh - 70.0,
            ),
            PathCmd::Line(sx0, cap),
            PathCmd::Line(x1, cap),
            PathCmd::Line(x1, 0.0),
            PathCmd::Line(sx0, 0.0),
            PathCmd::Line(sx0, 68.0),
            PathCmd::Cubic(
                sx0 - 40.0,
                20.0,
                bow_cx + rx_o * 0.35,
                cy - ry_o,
                bow_cx,
                cy - ry_o,
            ),
            PathCmd::Cubic(bow_cx - rx_o * k, cy - ry_o, x0, cy - ry_o * k, x0, cy),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let ix_l = x0 + v * 0.96;
    let ix_r = sx0 - 6.0;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        cy,
        ((ix_r - ix_l) * 0.5).max(36.0),
        (ry_o - h * 0.96).max(60.0),
        0.56,
        false,
    );
    vec![outer, inner]
}

fn lower_e(x0: f64, x1: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let cx = (x0 + x1) * 0.5;
    let cy = xh * 0.5;
    let rx_o = (x1 - x0) * 0.5;
    let ry_o = xh * 0.5 + ov;
    let bar_y0 = cy - h * 0.44;
    let bar_y1 = bar_y0 + (h * 0.84).min(198.0);
    let rx_i = (rx_o - v * 0.94).max(80.0);
    let ry_i = (ry_o - h * 0.94).max(80.0);
    let a_open = -0.46_f64;
    let bar_y0_c = bar_y0.clamp(cy - ry_i * 0.65, cy - 10.0);
    let inner_bar_a = PI + ((cy - bar_y0_c) / ry_i).asin();

    let mut outer = Vec::with_capacity(14);
    outer.push(PathCmd::Move(x1, bar_y0_c));
    outer.push(PathCmd::Line(x1, cy + 40.0));
    push_ellipse_arc(&mut outer, cx, cy, rx_o, ry_o, 0.08, PI, 2, Some(0.58));
    push_ellipse_arc(
        &mut outer,
        cx,
        cy,
        rx_o,
        ry_o,
        PI,
        2.0 * PI + a_open,
        2,
        Some(0.58),
    );
    outer.push(PathCmd::Line(
        cx + rx_i * crate::math::cos(a_open),
        cy + ry_i * crate::math::sin(a_open),
    ));
    push_ellipse_arc(
        &mut outer,
        cx,
        cy,
        rx_i,
        ry_i,
        2.0 * PI + a_open,
        inner_bar_a,
        2,
        None,
    );
    outer.push(PathCmd::Close);

    let icy = (bar_y1 + cy + ry_i) * 0.5;
    let iry = ((cy + ry_i) - bar_y1) * 0.5;
    let mut inner = Vec::with_capacity(8);
    inner.push(PathCmd::Move(cx - rx_i, bar_y1));
    inner.push(PathCmd::Line(cx + rx_i, bar_y1));
    push_ellipse_arc(
        &mut inner,
        cx,
        icy,
        rx_i,
        iry.max(24.0),
        0.0,
        PI,
        2,
        Some(0.55),
    );
    inner.push(PathCmd::Close);

    vec![
        MasterContour {
            cmds: outer,
            clockwise: true,
        },
        MasterContour {
            cmds: inner,
            clockwise: false,
        },
    ]
}

fn lower_f_upright(cx: f64, cap: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let sx0 = cx - v * 0.56;
    let sx1 = sx0 + v;
    let bar_l = sx0 - 130.0;
    let bar_r = sx1 + 150.0;
    let bar_y1 = xh;
    let bar_y0 = xh - h * 0.94;
    let hook_r = sx1 + 180.0;
    let arch_ry = (cap + ov - xh) * 0.90;
    let arch_y = cap + ov - arch_ry;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(sx0, 0.0),
            PathCmd::Line(sx0, bar_y0),
            PathCmd::Line(bar_l, bar_y0),
            PathCmd::Line(bar_l, bar_y1),
            PathCmd::Line(sx0, bar_y1),
            PathCmd::Line(sx0, arch_y),
            PathCmd::Cubic(sx0, cap + ov, sx0 + 90.0, cap + ov, hook_r, cap + ov),
            PathCmd::Line(hook_r, cap + ov - h * 0.94),
            PathCmd::Cubic(
                sx1 + 36.0,
                cap + ov - h * 0.94,
                sx1,
                arch_y + 60.0,
                sx1,
                arch_y,
            ),
            PathCmd::Line(sx1, bar_y1),
            PathCmd::Line(bar_r, bar_y1),
            PathCmd::Line(bar_r, bar_y0),
            PathCmd::Line(sx1, bar_y0),
            PathCmd::Line(sx1, 0.0),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_f_cursive(
    cx: f64,
    cap: f64,
    xh: f64,
    desc: f64,
    v: f64,
    h: f64,
    ov: f64,
) -> Vec<MasterContour> {
    let sx0 = cx - v * 0.50;
    let sx1 = sx0 + v;
    let bar_l = sx0 - 130.0;
    let bar_r = sx1 + 150.0;
    let bar_y1 = xh;
    let bar_y0 = xh - h * 0.94;
    let top_r = sx1 + 170.0;
    let bot_l = sx0 - 170.0;
    let top_y = cap + ov;
    let bot_y = desc + 24.0;
    let top_arch_y = top_y - 310.0;
    let bot_arch_y = bot_y + 290.0;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(bot_l, bot_y),
            PathCmd::Line(bot_l, bot_y + h * 0.92),
            PathCmd::Cubic(
                sx0 - 36.0,
                bot_y + h * 0.92,
                sx0,
                bot_arch_y - 60.0,
                sx0,
                bot_arch_y,
            ),
            PathCmd::Line(sx0, bar_y0),
            PathCmd::Line(bar_l, bar_y0),
            PathCmd::Line(bar_l, bar_y1),
            PathCmd::Line(sx0, bar_y1),
            PathCmd::Line(sx0, top_arch_y),
            PathCmd::Cubic(sx0, top_y, sx0 + 80.0, top_y, top_r, top_y),
            PathCmd::Line(top_r, top_y - h * 0.92),
            PathCmd::Cubic(
                sx1 + 36.0,
                top_y - h * 0.92,
                sx1,
                top_arch_y + 60.0,
                sx1,
                top_arch_y,
            ),
            PathCmd::Line(sx1, bar_y1),
            PathCmd::Line(bar_r, bar_y1),
            PathCmd::Line(bar_r, bar_y0),
            PathCmd::Line(sx1, bar_y0),
            PathCmd::Line(sx1, bot_arch_y),
            PathCmd::Cubic(sx1, bot_y, sx1 - 80.0, bot_y, bot_l, bot_y),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_g_single(
    x0: f64,
    x1: f64,
    xh: f64,
    desc: f64,
    v: f64,
    h: f64,
    ov: f64,
) -> Vec<MasterContour> {
    let sx0 = x1 - v;
    let cy = xh * 0.5;
    let ry_o = xh * 0.5 + ov;
    let bow_cx = (x0 + sx0) * 0.5 + 30.0;
    let rx_o = (bow_cx - x0).max(150.0);
    let hook_l = x0 + 48.0;
    let k = 0.58;
    let hook_y = desc + 10.0;
    let outer = MasterContour {
        cmds: vec![
            PathCmd::Move(x0, cy),
            PathCmd::Cubic(
                x0,
                cy + ry_o * k,
                bow_cx - rx_o * k,
                cy + ry_o,
                bow_cx,
                cy + ry_o,
            ),
            PathCmd::Cubic(
                bow_cx + rx_o * 0.35,
                cy + ry_o,
                sx0 - 30.0,
                xh - 20.0,
                sx0,
                xh - 70.0,
            ),
            PathCmd::Line(sx0, xh),
            PathCmd::Line(x1, xh),
            PathCmd::Line(x1, hook_y + 320.0),
            PathCmd::Cubic(x1, hook_y, bow_cx + 120.0, hook_y, hook_l, hook_y),
            PathCmd::Line(hook_l, hook_y + h * 0.92),
            PathCmd::Cubic(
                sx0 - 10.0,
                hook_y + h * 0.92,
                sx0,
                hook_y + 240.0,
                sx0,
                hook_y + 320.0,
            ),
            PathCmd::Line(sx0, 68.0),
            PathCmd::Cubic(
                sx0 - 30.0,
                20.0,
                bow_cx + rx_o * 0.35,
                cy - ry_o,
                bow_cx,
                cy - ry_o,
            ),
            PathCmd::Cubic(bow_cx - rx_o * k, cy - ry_o, x0, cy - ry_o * k, x0, cy),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let ix_l = x0 + v * 0.96;
    let ix_r = sx0 - 6.0;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        cy,
        ((ix_r - ix_l) * 0.5).max(36.0),
        (ry_o - h * 0.96).max(60.0),
        0.56,
        false,
    );
    vec![outer, inner]
}

fn lower_i_cursive(cx: f64, xh: f64, v: f64, h: f64, dot_r: f64) -> Vec<MasterContour> {
    let sx0 = cx - v * 0.5;
    let sx1 = sx0 + v;
    let sf = h * 0.92;
    let tail_r = sx1 + 120.0;
    let stem = MasterContour {
        cmds: vec![
            PathCmd::Move(sx0, 170.0),
            PathCmd::Line(sx0, xh),
            PathCmd::Line(sx1, xh),
            PathCmd::Line(sx1, 170.0),
            PathCmd::Cubic(sx1, sf, tail_r - 16.0, sf, tail_r, sf + 20.0),
            PathCmd::Line(tail_r, 0.0),
            PathCmd::Cubic(sx1 - 20.0, -16.0, sx0, 40.0, sx0, 170.0),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let dot_cy = (xh + 220.0 + dot_r).min(1480.0 - dot_r);
    vec![stem, circle_contour(cx, dot_cy, dot_r, true)]
}

fn lower_j(cx: f64, xh: f64, desc: f64, v: f64, h: f64, dot_r: f64) -> Vec<MasterContour> {
    let sx1 = cx + v * 0.5 + 16.0;
    let sx0 = sx1 - v;
    let hook_l = sx0 - 190.0;
    let bot_y = desc + 12.0;
    let arch_y = bot_y + 270.0;
    let stem = MasterContour {
        cmds: vec![
            PathCmd::Move(hook_l, bot_y),
            PathCmd::Line(hook_l, bot_y + h * 0.92),
            PathCmd::Cubic(
                sx0 - 18.0,
                bot_y + h * 0.92,
                sx0,
                arch_y - 60.0,
                sx0,
                arch_y,
            ),
            PathCmd::Line(sx0, xh),
            PathCmd::Line(sx1, xh),
            PathCmd::Line(sx1, arch_y),
            PathCmd::Cubic(sx1, bot_y, sx1 - 80.0, bot_y, hook_l, bot_y),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let dot_cy = (xh + 220.0 + dot_r).min(1480.0 - dot_r);
    vec![stem, circle_contour((sx0 + sx1) * 0.5, dot_cy, dot_r, true)]
}

fn lower_k(
    x0: f64,
    x1: f64,
    cap: f64,
    xh: f64,
    v: f64,
    d: f64,
    cursive: bool,
) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let join_y = xh * 0.44;
    let arm_top_l = (x1 - d * 1.06, xh);
    let arm_top_r = (x1, xh);
    let leg_bot_r = (x1 + if cursive { 24.0 } else { 8.0 }, 0.0);
    let leg_bot_l = (leg_bot_r.0 - d * 1.08, 0.0);
    let up_l_at_stem = line_intersect(arm_top_l, (sx1, join_y + d * 0.34), (sx1, 0.0), (sx1, xh));
    let inner_crotch = line_intersect(
        arm_top_r,
        (sx1 + d * 0.55, join_y + d * 0.08),
        leg_bot_r,
        (sx1 + d * 0.55, join_y + d * 0.08),
    );
    let lo_l_at_stem = line_intersect(
        (sx1 + 40.0, join_y - d * 0.12),
        leg_bot_l,
        (sx1, 0.0),
        (sx1, xh),
    );
    vec![poly_contour(
        &[
            (x0, 0.0),
            (x0, cap),
            (sx1, cap),
            (sx1, up_l_at_stem.1),
            arm_top_l,
            arm_top_r,
            inner_crotch,
            leg_bot_r,
            leg_bot_l,
            lo_l_at_stem,
            (sx1, 0.0),
        ],
        true,
    )]
}

fn lower_l_cursive(cx: f64, cap: f64, v: f64, h: f64) -> Vec<MasterContour> {
    let sx0 = cx - v * 0.5;
    let sx1 = sx0 + v;
    let sf = h * 0.92;
    let tail_r = sx1 + 120.0;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(sx0, 170.0),
            PathCmd::Line(sx0, cap),
            PathCmd::Line(sx1, cap),
            PathCmd::Line(sx1, 170.0),
            PathCmd::Cubic(sx1, sf, tail_r - 16.0, sf, tail_r, sf + 20.0),
            PathCmd::Line(tail_r, 0.0),
            PathCmd::Cubic(sx1 - 20.0, -16.0, sx0, 40.0, sx0, 170.0),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_m(w: f64, xh: f64, v: f64, h: f64, trap: f64) -> Vec<MasterContour> {
    let x0 = 96.0;
    let x1 = w - 96.0;
    let sv = (v * 0.90).min(242.0);
    let sh = (h * 0.88).min(208.0);
    let s1x0 = x0;
    let s1x1 = s1x0 + sv;
    let s3x1 = x1;
    let s3x0 = s3x1 - sv;
    let s2x0 = (x0 + x1) * 0.5 - sv * 0.5;
    let s2x1 = s2x0 + sv;
    let arch_out_y = xh - 240.0;
    let arch_in_y = xh - sh - 170.0;
    let crotch_y = (arch_in_y - trap * 0.6).max(220.0);
    let inner_top = xh - sh;
    let a1_mx = (s1x1 + s2x0) * 0.5;
    let a2_mx = (s2x1 + s3x0) * 0.5;
    let top_y = xh + 20.0;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(s1x0, 0.0),
            PathCmd::Line(s1x0, xh),
            PathCmd::Line(s1x1 - 8.0, xh),
            PathCmd::Line(s1x1, xh - sh * 0.68),
            PathCmd::Cubic(s1x1 + 40.0, top_y, a1_mx - 24.0, top_y, a1_mx, top_y),
            PathCmd::Cubic(
                a1_mx + 64.0,
                top_y,
                s2x0 + 64.0,
                top_y - 40.0,
                s2x0 + sv * 0.5,
                xh - sh * 0.62,
            ),
            PathCmd::Cubic(s2x1 + 28.0, top_y, a2_mx - 24.0, top_y, a2_mx, top_y),
            PathCmd::Cubic(
                s3x0 + 24.0,
                top_y,
                s3x1,
                arch_out_y + 90.0,
                s3x1,
                arch_out_y,
            ),
            PathCmd::Line(s3x1, 0.0),
            PathCmd::Line(s3x0, 0.0),
            PathCmd::Line(s3x0, arch_in_y),
            PathCmd::Cubic(
                s3x0,
                inner_top - 40.0,
                a2_mx + 20.0,
                inner_top,
                a2_mx,
                inner_top,
            ),
            PathCmd::Cubic(
                a2_mx - 20.0,
                inner_top,
                s2x1 + 6.0,
                arch_in_y + 20.0,
                s2x1,
                crotch_y,
            ),
            PathCmd::Line(s2x1, 0.0),
            PathCmd::Line(s2x0, 0.0),
            PathCmd::Line(s2x0, arch_in_y),
            PathCmd::Cubic(
                s2x0,
                inner_top - 40.0,
                a1_mx + 20.0,
                inner_top,
                a1_mx,
                inner_top,
            ),
            PathCmd::Cubic(
                a1_mx - 20.0,
                inner_top,
                s1x1 + 6.0,
                arch_in_y + 20.0,
                s1x1,
                crotch_y,
            ),
            PathCmd::Line(s1x1, 0.0),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_p(x0: f64, x1: f64, xh: f64, desc: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let cy = xh * 0.5;
    let ry_o = xh * 0.5 + ov;
    let bow_cx = (sx1 + x1) * 0.5 - 30.0;
    let rx_o = (x1 - bow_cx).max(160.0);
    let k = 0.58;
    let outer = MasterContour {
        cmds: vec![
            PathCmd::Move(x0, desc),
            PathCmd::Line(x0, xh),
            PathCmd::Line(sx1, xh),
            PathCmd::Line(sx1, xh - 70.0),
            PathCmd::Cubic(
                sx1 + 40.0,
                cy + ry_o,
                bow_cx - rx_o * 0.35,
                cy + ry_o,
                bow_cx,
                cy + ry_o,
            ),
            PathCmd::Cubic(bow_cx + rx_o * k, cy + ry_o, x1, cy + ry_o * k, x1, cy),
            PathCmd::Cubic(
                x1,
                cy - ry_o * k,
                bow_cx + rx_o * k,
                cy - ry_o,
                bow_cx,
                cy - ry_o,
            ),
            PathCmd::Cubic(bow_cx - rx_o * 0.35, cy - ry_o, sx1 + 40.0, 20.0, sx1, 68.0),
            PathCmd::Line(sx1, desc),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let ix_l = sx1 + 6.0;
    let ix_r = x1 - v * 0.96;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        cy,
        ((ix_r - ix_l) * 0.5).max(36.0),
        (ry_o - h * 0.96).max(60.0),
        0.56,
        false,
    );
    vec![outer, inner]
}

fn lower_q(x0: f64, x1: f64, xh: f64, desc: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let sx0 = x1 - v;
    let cy = xh * 0.5;
    let ry_o = xh * 0.5 + ov;
    let bow_cx = (x0 + sx0) * 0.5 + 30.0;
    let rx_o = (bow_cx - x0).max(160.0);
    let k = 0.58;
    let outer = MasterContour {
        cmds: vec![
            PathCmd::Move(x0, cy),
            PathCmd::Cubic(
                x0,
                cy + ry_o * k,
                bow_cx - rx_o * k,
                cy + ry_o,
                bow_cx,
                cy + ry_o,
            ),
            PathCmd::Cubic(
                bow_cx + rx_o * 0.35,
                cy + ry_o,
                sx0 - 40.0,
                xh - 20.0,
                sx0,
                xh - 70.0,
            ),
            PathCmd::Line(sx0, xh),
            PathCmd::Line(x1, xh),
            PathCmd::Line(x1, desc),
            PathCmd::Line(sx0, desc),
            PathCmd::Line(sx0, 68.0),
            PathCmd::Cubic(
                sx0 - 40.0,
                20.0,
                bow_cx + rx_o * 0.35,
                cy - ry_o,
                bow_cx,
                cy - ry_o,
            ),
            PathCmd::Cubic(bow_cx - rx_o * k, cy - ry_o, x0, cy - ry_o * k, x0, cy),
            PathCmd::Close,
        ],
        clockwise: true,
    };
    let ix_l = x0 + v * 0.96;
    let ix_r = sx0 - 6.0;
    let inner = superellipse_contour(
        (ix_l + ix_r) * 0.5,
        cy,
        ((ix_r - ix_l) * 0.5).max(36.0),
        (ry_o - h * 0.96).max(60.0),
        0.56,
        false,
    );
    vec![outer, inner]
}

fn lower_r_upright(x0: f64, x1: f64, xh: f64, v: f64, h: f64, trap: f64) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let top_y = xh + 24.0;
    let crotch_y = (xh - h - 180.0 - trap * 0.4).max(380.0);
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(x0, 0.0),
            PathCmd::Line(x0, xh),
            PathCmd::Line(sx1 - 10.0, xh),
            PathCmd::Line(sx1, xh - h * 0.72),
            PathCmd::Cubic(sx1 + 40.0, top_y, sx1 + 120.0, top_y, x1, top_y),
            PathCmd::Line(x1, top_y - h * 0.96),
            PathCmd::Cubic(
                sx1 + 90.0,
                top_y - h * 0.96,
                sx1 + 20.0,
                xh - h * 1.12,
                sx1,
                crotch_y,
            ),
            PathCmd::Line(sx1, 0.0),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_r_cursive(x0: f64, x1: f64, xh: f64, v: f64, h: f64, trap: f64) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let top_y = xh + 24.0;
    let crotch_y = (xh - h - 180.0 - trap * 0.4).max(380.0);
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(x0, 0.0),
            PathCmd::Line(x0, xh),
            PathCmd::Line(sx1 - 8.0, xh),
            PathCmd::Line(sx1, xh - h * 0.70),
            PathCmd::Cubic(sx1 + 46.0, top_y, sx1 + 150.0, top_y, x1, top_y - 36.0),
            PathCmd::Line(x1 - 24.0, top_y - h * 1.16),
            PathCmd::Cubic(
                sx1 + 110.0,
                top_y - h * 0.90,
                sx1 + 18.0,
                xh - h * 1.08,
                sx1,
                crotch_y,
            ),
            PathCmd::Line(sx1, 0.0),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_t(cx: f64, w: f64, cap: f64, xh: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let sx0 = cx - v * 0.56;
    let sx1 = sx0 + v;
    let bar_l = 42.0;
    let bar_r = w - 42.0;
    let bar_y1 = xh;
    let bar_y0 = xh - h * 0.94;
    let top_y = cap * 0.96;
    let bot_y = -ov;
    let arch_y = 320.0;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(sx0, arch_y),
            PathCmd::Line(sx0, bar_y0),
            PathCmd::Line(bar_l, bar_y0),
            PathCmd::Line(bar_l, bar_y1),
            PathCmd::Line(sx0, bar_y1),
            PathCmd::Line(sx0, top_y),
            PathCmd::Line(sx1, top_y),
            PathCmd::Line(sx1, bar_y1),
            PathCmd::Line(bar_r, bar_y1),
            PathCmd::Line(bar_r, bar_y0),
            PathCmd::Line(sx1, bar_y0),
            PathCmd::Line(sx1, arch_y),
            PathCmd::Cubic(
                sx1,
                bot_y + h * 0.92,
                sx1 + 40.0,
                bot_y + h * 0.92,
                bar_r,
                bot_y + h * 0.92,
            ),
            PathCmd::Line(bar_r, bot_y),
            PathCmd::Cubic(sx0 + 60.0, bot_y, sx0, bot_y + 120.0, sx0, arch_y),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_v(w: f64, xh: f64, d: f64) -> Vec<MasterContour> {
    let lx = 58.0;
    let rx = w - 58.0;
    let cx = w * 0.5;
    let leg_x = d * 1.04;
    let apex_h = d * 0.54;
    vec![poly_contour(
        &[
            (lx, xh),
            (lx + leg_x, xh),
            (cx, d * 1.14),
            (rx - leg_x, xh),
            (rx, xh),
            (cx + apex_h, 0.0),
            (cx - apex_h, 0.0),
        ],
        true,
    )]
}

fn lower_w(w: f64, xh: f64, d: f64) -> Vec<MasterContour> {
    let lx = 52.0;
    let rx = w - 52.0;
    let cx = w * 0.5;
    let dw = (d * 0.88).min(228.0);
    let q1 = lx + (rx - lx) * 0.27;
    let q3 = lx + (rx - lx) * 0.73;
    let peak_y = xh * 0.92;
    vec![poly_contour(
        &[
            (lx, xh),
            (lx + dw, xh),
            (q1 + dw * 0.14, dw * 1.18),
            (cx - dw * 0.40, peak_y),
            (cx + dw * 0.40, peak_y),
            (q3 - dw * 0.14, dw * 1.18),
            (rx - dw, xh),
            (rx, xh),
            (q3 + dw * 0.40, 0.0),
            (q3 - dw * 0.40, 0.0),
            (cx, peak_y - dw * 1.38),
            (q1 + dw * 0.40, 0.0),
            (q1 - dw * 0.40, 0.0),
        ],
        true,
    )]
}

fn lower_y_upright(w: f64, xh: f64, desc: f64, d: f64) -> Vec<MasterContour> {
    let lx = 58.0;
    let rx = w - 58.0;
    let cx = w * 0.5;
    let leg_x = d * 1.02;
    let bot_r = cx - 36.0;
    let bot_l = bot_r - leg_x;
    vec![poly_contour(
        &[
            (lx, xh),
            (lx + leg_x, xh),
            (cx + 12.0, d * 1.12),
            (rx - leg_x, xh),
            (rx, xh),
            (bot_r, desc),
            (bot_l, desc),
            (cx - leg_x * 0.48, 0.0),
        ],
        true,
    )]
}

fn lower_y_cursive(w: f64, xh: f64, desc: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let x0 = 88.0;
    let x1 = w - 88.0;
    let sx0 = x1 - v;
    let cy = xh * 0.44;
    let rx_o = (x1 - x0) * 0.5;
    let ry_o = (cy + ov).max(160.0);
    let hook_l = x0 + 28.0;
    let bot_y = desc + 10.0;
    vec![MasterContour {
        cmds: vec![
            PathCmd::Move(x0, xh),
            PathCmd::Line(x0 + v, xh),
            PathCmd::Line(x0 + v, cy),
            PathCmd::Cubic(x0 + v, h * 0.90, (x0 + x1) * 0.5 - 40.0, h * 0.90, sx0, cy),
            PathCmd::Line(sx0, xh),
            PathCmd::Line(x1, xh),
            PathCmd::Line(x1, bot_y + 300.0),
            PathCmd::Cubic(x1, bot_y, sx0 - 20.0, bot_y, hook_l, bot_y),
            PathCmd::Line(hook_l, bot_y + h * 0.92),
            PathCmd::Cubic(
                sx0 - 10.0,
                bot_y + h * 0.92,
                sx0,
                bot_y + 220.0,
                sx0,
                bot_y + 300.0,
            ),
            PathCmd::Line(sx0, 68.0),
            PathCmd::Cubic(sx0 - 40.0, -ov, x0 + rx_o * 0.5, -ov, x0, cy - ry_o * 0.2),
            PathCmd::Close,
        ],
        clockwise: true,
    }]
}

fn lower_z(x0: f64, x1: f64, xh: f64, h: f64, d: f64) -> Vec<MasterContour> {
    let diag_l = line_intersect(
        (x0, h),
        (x1 - d * 1.04, xh - h),
        (0.0, xh - h),
        (x1 + 100.0, xh - h),
    );
    let diag_r = line_intersect((x0 + d * 1.04, h), (x1, xh - h), (0.0, h), (x1 + 100.0, h));
    vec![poly_contour(
        &[
            (x0, 0.0),
            (x0, h),
            diag_l,
            (x0, xh - h),
            (x0, xh),
            (x1, xh),
            (x1, xh - h),
            diag_r,
            (x1, h),
            (x1, 0.0),
        ],
        true,
    )]
}
