//! Declarative zero-overlap, point-compatible Proportional UI-Sans masters for `'A'..='Z'`.

use std::f64::consts::PI;

use super::SansMetrics;
use crate::masters::geom::{
    SQUIRCLE_K, diagonal_cross_contour, line_intersect, open_bowl_contour, poly_contour,
    push_ellipse_arc, rect_contour, s_curve_contour, superellipse_contour, u_bowl_contour,
};
use crate::masters::{MasterContour, MasterGlyph};
use crate::outline::PathCmd;

/// Proportional neo-grotesque advance width for uppercase `'A'..='Z'`.
#[must_use]
pub const fn upper_advance(ch: char) -> f64 {
    match ch {
        'I' => 500.0,
        'J' => 960.0,
        'L' => 1040.0,
        'F' => 1080.0,
        'E' => 1120.0,
        'T' => 1160.0,
        'P' | 'Z' | 'S' => 1180.0,
        'B' => 1220.0,
        'R' => 1240.0,
        'K' | 'X' | 'Y' => 1260.0,
        'C' | 'V' => 1280.0,
        'A' | 'D' => 1320.0,
        'H' | 'N' | 'U' => 1340.0,
        'G' => 1360.0,
        'O' | 'Q' => 1380.0,
        'M' => 1600.0,
        'W' => 1760.0,
        _ => 1220.0,
    }
}

/// Builds the point-compatible Proportional UI-Sans master for one uppercase letter `'A'..='Z'`.
#[must_use]
pub fn build_upper(ch: char, m: SansMetrics) -> MasterGlyph {
    let w = upper_advance(ch);
    let cap = m.cap;
    let v = m.v;
    let h = m.h;
    let d = m.d;
    let ov = m.ov;
    let cx = w * 0.5;
    let pad = 112.0;
    let rpad = 86.0;

    let contours = match ch {
        'A' => upper_a(w, cap, h, d),
        'B' => upper_b(pad, w - pad, cap, v, h),
        'C' => vec![open_bowl_contour(
            cx + 24.0,
            cap * 0.5,
            w * 0.5 - rpad + 8.0,
            cap * 0.5 + ov,
            (w * 0.5 - rpad + 8.0 - v * 0.96).max(160.0),
            (cap * 0.5 + ov - h * 0.96).max(240.0),
            0.58,
            2.0 * PI - 0.58,
            6,
        )],
        'D' => upper_d(pad, w - rpad, cap, v, h),
        'E' => vec![poly_contour(
            &[
                (pad, 0.0),
                (pad, cap),
                (w - 92.0, cap),
                (w - 92.0, cap - h),
                (pad + v, cap - h),
                (pad + v, cap * 0.52 + h * 0.46),
                (w - 168.0, cap * 0.52 + h * 0.46),
                (w - 168.0, cap * 0.52 - h * 0.50),
                (pad + v, cap * 0.52 - h * 0.50),
                (pad + v, h),
                (w - 84.0, h),
                (w - 84.0, 0.0),
            ],
            true,
        )],
        'F' => vec![poly_contour(
            &[
                (pad, 0.0),
                (pad, cap),
                (w - 84.0, cap),
                (w - 84.0, cap - h),
                (pad + v, cap - h),
                (pad + v, cap * 0.48 + h * 0.48),
                (w - 168.0, cap * 0.48 + h * 0.48),
                (w - 168.0, cap * 0.48 - h * 0.48),
                (pad + v, cap * 0.48 - h * 0.48),
                (pad + v, 0.0),
            ],
            true,
        )],
        'G' => upper_g(rpad, w - rpad, cap, v, h, ov),
        'H' => vec![poly_contour(
            &[
                (pad, 0.0),
                (pad, cap),
                (pad + v, cap),
                (pad + v, cap * 0.52 + h * 0.48),
                (w - pad - v, cap * 0.52 + h * 0.48),
                (w - pad - v, cap),
                (w - pad, cap),
                (w - pad, 0.0),
                (w - pad - v, 0.0),
                (w - pad - v, cap * 0.52 - h * 0.48),
                (pad + v, cap * 0.52 - h * 0.48),
                (pad + v, 0.0),
            ],
            true,
        )],
        // Clean neo-grotesque 'I' (no coding slab serifs).
        'I' => vec![rect_contour(cx - v * 0.5, 0.0, cx + v * 0.5, cap, true)],
        'J' => upper_j(w, cap, v, h, ov),
        'K' => upper_k(pad, w - 76.0, cap, v, d),
        'L' => vec![poly_contour(
            &[
                (pad, 0.0),
                (pad, cap),
                (pad + v, cap),
                (pad + v, h),
                (w - 76.0, h),
                (w - 76.0, 0.0),
            ],
            true,
        )],
        'M' => upper_m(w, cap, v, d),
        'N' => upper_n(pad, w - pad, cap, v, d),
        'O' => {
            let rx_o = w * 0.5 - rpad;
            let ry_o = cap * 0.5 + ov;
            vec![
                superellipse_contour(cx, cap * 0.5, rx_o, ry_o, SQUIRCLE_K, true),
                superellipse_contour(
                    cx,
                    cap * 0.5,
                    (rx_o - v * 0.98).max(140.0),
                    (ry_o - h * 0.98).max(180.0),
                    0.56,
                    false,
                ),
            ]
        }
        'P' => upper_p(pad, w - rpad, cap, v, h),
        'Q' => upper_q(cx, cap, rpad, w, v, h, ov),
        'R' => upper_r(pad, w - rpad, cap, v, h, d),
        'S' => vec![s_curve_contour(
            cx,
            -ov,
            cap + ov,
            w * 0.5 - rpad - 20.0,
            w * 0.5 - rpad + 8.0,
            v * 0.96,
            h * 0.96,
            0.38,
            0.40,
        )],
        'T' => {
            let sx0 = cx - v * 0.5;
            let sx1 = cx + v * 0.5;
            vec![poly_contour(
                &[
                    (sx0, 0.0),
                    (sx0, cap - h),
                    (52.0, cap - h),
                    (52.0, cap),
                    (w - 52.0, cap),
                    (w - 52.0, cap - h),
                    (sx1, cap - h),
                    (sx1, 0.0),
                ],
                true,
            )]
        }
        'U' => vec![u_bowl_contour(
            pad - 8.0,
            w - pad + 8.0,
            -ov,
            cap,
            v * 0.98,
            h * 0.96,
        )],
        'V' => upper_v(w, cap, d),
        'W' => upper_w(w, cap, d),
        'X' => vec![diagonal_cross_contour(76.0, 0.0, w - 76.0, cap, d * 1.12)],
        'Y' => upper_y(w, cap, v, d),
        'Z' => upper_z(86.0, w - 86.0, cap, h, d),
        _ => vec![rect_contour(pad, 0.0, w - pad, cap, true)],
    };

    MasterGlyph {
        contours,
        advance: w as u16,
    }
}

fn upper_a(w: f64, cap: f64, h: f64, d: f64) -> Vec<MasterContour> {
    let lx = 58.0;
    let rx = w - 58.0;
    let cx = w * 0.5;
    let bar_y0 = cap * 0.30 - h * 0.42;
    let bar_y1 = bar_y0 + h * 0.94;
    let leg_x = d * 1.06;
    let apex_half = d * 0.56;
    let bl_in = line_intersect(
        (lx + leg_x, 0.0),
        (cx, cap - h * 1.18),
        (0.0, bar_y0),
        (w, bar_y0),
    );
    let br_in = line_intersect(
        (rx - leg_x, 0.0),
        (cx, cap - h * 1.18),
        (0.0, bar_y0),
        (w, bar_y0),
    );
    let outer = poly_contour(
        &[
            (lx, 0.0),
            (cx - apex_half, cap),
            (cx + apex_half, cap),
            (rx, 0.0),
            (rx - leg_x, 0.0),
            br_in,
            bl_in,
            (lx + leg_x, 0.0),
        ],
        true,
    );
    let tl = line_intersect(
        (lx + leg_x, 0.0),
        (cx, cap - h * 1.18),
        (0.0, bar_y1),
        (w, bar_y1),
    );
    let tr = line_intersect(
        (rx - leg_x, 0.0),
        (cx, cap - h * 1.18),
        (0.0, bar_y1),
        (w, bar_y1),
    );
    let inner = poly_contour(&[tl, tr, (cx, cap - h * 1.18)], false);
    vec![outer, inner]
}

fn upper_b(x0: f64, x1: f64, cap: f64, v: f64, h: f64) -> Vec<MasterContour> {
    let mid_y = cap * 0.52;
    let r_top = x1 - 48.0;
    let r_bot = x1 + 6.0;
    let top_cy = (cap + mid_y) * 0.5;
    let top_ry = (cap - mid_y) * 0.5;
    let bot_top = mid_y - h * 0.08;
    let bot_ry = bot_top * 0.5;
    let top_cx = (r_top - top_ry * 0.85).max(x0 + v + 140.0);
    let bot_cx = (r_bot - bot_ry * 0.85).max(x0 + v + 170.0);
    let tr_x = (r_top - top_cx).max(160.0);
    let br_x = (r_bot - bot_cx).max(180.0);
    let waist_x = bot_cx - 40.0;
    let mut cmds = Vec::with_capacity(14);
    cmds.push(PathCmd::Move(x0, 0.0));
    cmds.push(PathCmd::Line(x0, cap));
    cmds.push(PathCmd::Line(top_cx, cap));
    push_ellipse_arc(
        &mut cmds,
        top_cx,
        top_cy,
        tr_x,
        top_ry,
        PI * 0.5,
        -PI * 0.5,
        2,
        Some(0.58),
    );
    cmds.push(PathCmd::Line(waist_x.max(top_cx), mid_y));
    cmds.push(PathCmd::Line(waist_x.max(top_cx), bot_top));
    cmds.push(PathCmd::Line(bot_cx, bot_top));
    push_ellipse_arc(
        &mut cmds,
        bot_cx,
        bot_ry,
        br_x,
        bot_ry,
        PI * 0.5,
        -PI * 0.5,
        2,
        Some(0.58),
    );
    cmds.push(PathCmd::Close);

    let h_in = h * 0.90;
    let v_in = v * 0.92;
    let mut ic1 = Vec::with_capacity(8);
    let iy_top_bot = mid_y + h_in * 0.48;
    let iy_top_top = cap - h_in;
    let ir_top_y = (iy_top_top - iy_top_bot) * 0.5;
    let ic_top_cy = (iy_top_top + iy_top_bot) * 0.5;
    let ic_top_x = top_cx.max(x0 + v + 40.0);
    let ir_top_x = (r_top - v_in - ic_top_x).max(40.0);
    ic1.push(PathCmd::Move(x0 + v, iy_top_bot));
    ic1.push(PathCmd::Line(ic_top_x, iy_top_bot));
    push_ellipse_arc(
        &mut ic1,
        ic_top_x,
        ic_top_cy,
        ir_top_x,
        ir_top_y,
        -PI * 0.5,
        PI * 0.5,
        2,
        Some(0.55),
    );
    ic1.push(PathCmd::Line(x0 + v, iy_top_top));
    ic1.push(PathCmd::Close);

    let mut ic2 = Vec::with_capacity(8);
    let iy_bot_bot = h_in;
    let iy_bot_top = mid_y - h_in * 0.48;
    let ir_bot_y = (iy_bot_top - iy_bot_bot) * 0.5;
    let ic_bot_cy = (iy_bot_top + iy_bot_bot) * 0.5;
    let ic_bot_x = bot_cx.max(x0 + v + 40.0);
    let ir_bot_x = (r_bot - v_in - ic_bot_x).max(40.0);
    ic2.push(PathCmd::Move(x0 + v, iy_bot_bot));
    ic2.push(PathCmd::Line(ic_bot_x, iy_bot_bot));
    push_ellipse_arc(
        &mut ic2,
        ic_bot_x,
        ic_bot_cy,
        ir_bot_x,
        ir_bot_y,
        -PI * 0.5,
        PI * 0.5,
        2,
        Some(0.55),
    );
    ic2.push(PathCmd::Line(x0 + v, iy_bot_top));
    ic2.push(PathCmd::Close);

    vec![
        MasterContour {
            cmds,
            clockwise: true,
        },
        MasterContour {
            cmds: ic1,
            clockwise: false,
        },
        MasterContour {
            cmds: ic2,
            clockwise: false,
        },
    ]
}

fn upper_d(x0: f64, x1: f64, cap: f64, v: f64, h: f64) -> Vec<MasterContour> {
    let mid_y = cap * 0.5;
    let bow_cx = (x0 + v + (x1 - x0 - v) * 0.25).min(x1 - cap * 0.40);
    let rx_out = (x1 - bow_cx).max(240.0);
    let mut outer = Vec::with_capacity(8);
    outer.push(PathCmd::Move(x0, 0.0));
    outer.push(PathCmd::Line(x0, cap));
    outer.push(PathCmd::Line(bow_cx, cap));
    push_ellipse_arc(
        &mut outer,
        bow_cx,
        mid_y,
        rx_out,
        mid_y,
        PI * 0.5,
        -PI * 0.5,
        2,
        Some(SQUIRCLE_K),
    );
    outer.push(PathCmd::Close);

    let inner_x0 = x0 + v;
    let inner_ry = mid_y - h * 0.96;
    let inner_rx = (rx_out - v * 0.96).max(80.0);
    let inner_cx = bow_cx.max(inner_x0 + 20.0);
    let mut inner = Vec::with_capacity(8);
    inner.push(PathCmd::Move(inner_x0, h * 0.96));
    inner.push(PathCmd::Line(inner_cx, h * 0.96));
    push_ellipse_arc(
        &mut inner,
        inner_cx,
        mid_y,
        inner_rx,
        inner_ry,
        -PI * 0.5,
        PI * 0.5,
        2,
        Some(0.57),
    );
    inner.push(PathCmd::Line(inner_x0, cap - h * 0.96));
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

fn upper_g(x0: f64, x1: f64, cap: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let cx = (x0 + x1) * 0.5 + 16.0;
    let cy = cap * 0.5;
    let rx_o = (x1 - x0) * 0.5;
    let ry_o = cap * 0.5 + ov;
    let rx_i = (rx_o - v * 0.96).max(140.0);
    let ry_i = (ry_o - h * 0.96).max(180.0);
    let a_top = 0.56;
    let spur_y1 = cap * 0.44 + h * 0.36;
    let spur_y0 = spur_y1 - h * 0.90;
    let spur_l = cx + 10.0;
    let outer_end_a = -0.10_f64;
    let inner_start_a = ((spur_y0 - cy) / ry_i).clamp(-0.8, 0.8).asin();

    let mut cmds = Vec::with_capacity(20);
    cmds.push(PathCmd::Move(
        cx + rx_o * crate::math::cos(a_top),
        cy + ry_o * crate::math::sin(a_top),
    ));
    push_ellipse_arc(&mut cmds, cx, cy, rx_o, ry_o, a_top, PI, 2, Some(0.58));
    push_ellipse_arc(
        &mut cmds,
        cx,
        cy,
        rx_o,
        ry_o,
        PI,
        2.0 * PI + outer_end_a,
        3,
        Some(0.58),
    );
    cmds.push(PathCmd::Line(
        cx + rx_o * crate::math::cos(outer_end_a),
        spur_y1,
    ));
    cmds.push(PathCmd::Line(spur_l, spur_y1));
    cmds.push(PathCmd::Line(spur_l, spur_y0));
    cmds.push(PathCmd::Line(
        cx + rx_i * crate::math::cos(inner_start_a),
        spur_y0,
    ));
    push_ellipse_arc(
        &mut cmds,
        cx,
        cy,
        rx_i,
        ry_i,
        2.0 * PI + inner_start_a,
        PI,
        3,
        Some(0.55),
    );
    push_ellipse_arc(&mut cmds, cx, cy, rx_i, ry_i, PI, a_top, 2, Some(0.55));
    cmds.push(PathCmd::Close);

    vec![MasterContour {
        cmds,
        clockwise: true,
    }]
}

fn upper_j(w: f64, cap: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let right_x = w - 128.0;
    let stem_l = right_x - v;
    let hook_l = 86.0;
    let cx = (hook_l + right_x) * 0.5;
    let rx_o = (right_x - hook_l) * 0.5;
    let ry_o = (rx_o * 0.92).min(cap * 0.36);
    let cy = -ov + ry_o;
    let rx_i = (rx_o - v).max(52.0);
    let ry_i = (ry_o - h).max(48.0);
    let mut cmds = Vec::with_capacity(14);
    cmds.push(PathCmd::Move(stem_l, cap));
    cmds.push(PathCmd::Line(right_x, cap));
    cmds.push(PathCmd::Line(right_x, cy));
    push_ellipse_arc(&mut cmds, cx, cy, rx_o, ry_o, 0.0, -PI, 2, Some(0.58));
    cmds.push(PathCmd::Line(cx - rx_i, cy));
    push_ellipse_arc(&mut cmds, cx, cy, rx_i, ry_i, -PI, 0.0, 2, Some(0.55));
    cmds.push(PathCmd::Close);
    vec![MasterContour {
        cmds,
        clockwise: true,
    }]
}

fn upper_k(x0: f64, x1: f64, cap: f64, v: f64, d: f64) -> Vec<MasterContour> {
    let sx1 = x0 + v;
    let join_y = cap * 0.44;
    let arm_top_l = (x1 - d * 1.12, cap);
    let arm_top_r = (x1, cap);
    let leg_bot_r = (x1 + 12.0, 0.0);
    let leg_bot_l = (x1 + 12.0 - d * 1.12, 0.0);
    let up_l_at_stem = line_intersect(arm_top_l, (sx1, join_y + d * 0.35), (sx1, 0.0), (sx1, cap));
    let inner_crotch = line_intersect(
        arm_top_r,
        (sx1 + d * 0.55, join_y + d * 0.10),
        leg_bot_r,
        (sx1 + d * 0.55, join_y + d * 0.10),
    );
    let lo_l_at_stem = line_intersect(
        (sx1 + 40.0, join_y - d * 0.10),
        leg_bot_l,
        (sx1, 0.0),
        (sx1, cap),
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

fn upper_m(w: f64, cap: f64, v: f64, d: f64) -> Vec<MasterContour> {
    let lx = 112.0;
    let rx = w - 112.0;
    let cx = w * 0.5;
    let sw = v * 0.94;
    let dw = d * 0.92;
    let mid_y_bot = cap * 0.14;
    let mid_y_top = mid_y_bot + dw * 1.50;
    let left_inner = line_intersect(
        (lx + sw, cap),
        (cx, mid_y_top),
        (lx + sw, 0.0),
        (lx + sw, cap),
    );
    let right_inner = line_intersect(
        (rx - sw, cap),
        (cx, mid_y_top),
        (rx - sw, 0.0),
        (rx - sw, cap),
    );
    vec![poly_contour(
        &[
            (lx, 0.0),
            (lx, cap),
            (lx + sw + dw * 0.35, cap),
            (cx, mid_y_top),
            (rx - sw - dw * 0.35, cap),
            (rx, cap),
            (rx, 0.0),
            (rx - sw, 0.0),
            (rx - sw, right_inner.1 - 90.0),
            (cx + dw * 0.44, mid_y_bot),
            (cx - dw * 0.44, mid_y_bot),
            (lx + sw, left_inner.1 - 90.0),
            (lx + sw, 0.0),
        ],
        true,
    )]
}

fn upper_n(x0: f64, x1: f64, cap: f64, v: f64, d: f64) -> Vec<MasterContour> {
    let sw = v * 0.96;
    let dw = d * 0.98;
    let diag_l_at_left = line_intersect(
        (x0 + sw * 0.30, cap),
        (x1 - sw - dw * 0.45, 0.0),
        (x0 + sw, 0.0),
        (x0 + sw, cap),
    );
    let diag_r_at_right = line_intersect(
        (x0 + sw + dw * 0.45, cap),
        (x1 - sw * 0.30, 0.0),
        (x1 - sw, 0.0),
        (x1 - sw, cap),
    );
    vec![poly_contour(
        &[
            (x0, 0.0),
            (x0, cap),
            (x0 + sw + dw * 0.45, cap),
            (x1 - sw, diag_r_at_right.1),
            (x1 - sw, cap),
            (x1, cap),
            (x1, 0.0),
            (x1 - sw - dw * 0.45, 0.0),
            (x0 + sw, diag_l_at_left.1),
            (x0 + sw, 0.0),
        ],
        true,
    )]
}

fn upper_p(x0: f64, x1: f64, cap: f64, v: f64, h: f64) -> Vec<MasterContour> {
    let mid_y = cap * 0.42;
    let cy = (cap + mid_y) * 0.5;
    let ry_o = (cap - mid_y) * 0.5;
    let bow_cx = (x1 - ry_o * 0.85).max(x0 + v + 80.0);
    let rx_o = (x1 - bow_cx).max(160.0);
    let mut outer = Vec::with_capacity(10);
    outer.push(PathCmd::Move(x0, 0.0));
    outer.push(PathCmd::Line(x0, cap));
    outer.push(PathCmd::Line(bow_cx, cap));
    push_ellipse_arc(
        &mut outer,
        bow_cx,
        cy,
        rx_o,
        ry_o,
        PI * 0.5,
        -PI * 0.5,
        2,
        Some(0.58),
    );
    outer.push(PathCmd::Line(x0 + v, mid_y));
    outer.push(PathCmd::Line(x0 + v, 0.0));
    outer.push(PathCmd::Close);

    let ry_i = (ry_o - h * 0.94).max(40.0);
    let rx_i = (rx_o - v * 0.92).max(40.0);
    let ix0 = x0 + v;
    let icx = bow_cx.max(ix0 + 10.0);
    let mut inner = Vec::with_capacity(8);
    inner.push(PathCmd::Move(ix0, mid_y + h * 0.94));
    inner.push(PathCmd::Line(icx, mid_y + h * 0.94));
    push_ellipse_arc(
        &mut inner,
        icx,
        cy,
        rx_i,
        ry_i,
        -PI * 0.5,
        PI * 0.5,
        2,
        Some(0.55),
    );
    inner.push(PathCmd::Line(ix0, cap - h * 0.94));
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

fn upper_q(cx: f64, cap: f64, rpad: f64, w: f64, v: f64, h: f64, ov: f64) -> Vec<MasterContour> {
    let rx_o = w * 0.5 - rpad;
    let ry_o = cap * 0.5 + ov;
    let cy = cap * 0.5;
    let a_tail_r = -0.58_f64;
    let a_tail_l = -1.04_f64;
    let tail_r_base = (
        cx + rx_o * crate::math::cos(a_tail_r),
        cy + ry_o * crate::math::sin(a_tail_r),
    );
    let tail_l_base = (
        cx + rx_o * crate::math::cos(a_tail_l),
        cy + ry_o * crate::math::sin(a_tail_l),
    );
    let tail_tip_r = (w - rpad + 26.0, -78.0);
    let tail_tip_l = (tail_tip_r.0 - v * 0.94, -124.0);

    let mut outer = Vec::with_capacity(14);
    outer.push(PathCmd::Move(cx - rx_o, cy));
    push_ellipse_arc(&mut outer, cx, cy, rx_o, ry_o, PI, 0.0, 2, Some(SQUIRCLE_K));
    push_ellipse_arc(&mut outer, cx, cy, rx_o, ry_o, 0.0, a_tail_r, 1, None);
    outer.push(PathCmd::Line(tail_r_base.0, tail_r_base.1));
    outer.push(PathCmd::Line(tail_tip_r.0, tail_tip_r.1));
    outer.push(PathCmd::Line(tail_tip_l.0, tail_tip_l.1));
    outer.push(PathCmd::Line(tail_l_base.0, tail_l_base.1));
    push_ellipse_arc(&mut outer, cx, cy, rx_o, ry_o, a_tail_l, -PI, 2, Some(0.58));
    outer.push(PathCmd::Close);

    let inner = superellipse_contour(
        cx,
        cy,
        (rx_o - v * 0.98).max(140.0),
        (ry_o - h * 0.98).max(180.0),
        0.56,
        false,
    );
    vec![
        MasterContour {
            cmds: outer,
            clockwise: true,
        },
        inner,
    ]
}

fn upper_r(x0: f64, x1: f64, cap: f64, v: f64, h: f64, d: f64) -> Vec<MasterContour> {
    let mid_y = cap * 0.44;
    let cy = (cap + mid_y) * 0.5;
    let ry_o = (cap - mid_y) * 0.5;
    let r_bow = x1 - 24.0;
    let bow_cx = (r_bow - ry_o * 0.85).max(x0 + v + 80.0);
    let rx_o = (r_bow - bow_cx).max(160.0);
    let leg_l_top = (bow_cx - 20.0, mid_y);
    let leg_r_top = (bow_cx - 20.0 + d * 1.04, mid_y + 12.0);
    let leg_r_bot = (x1 + 12.0, 0.0);
    let leg_l_bot = (x1 + 12.0 - d * 1.06, 0.0);

    let mut outer = Vec::with_capacity(14);
    outer.push(PathCmd::Move(x0, 0.0));
    outer.push(PathCmd::Line(x0, cap));
    outer.push(PathCmd::Line(bow_cx, cap));
    push_ellipse_arc(
        &mut outer,
        bow_cx,
        cy,
        rx_o,
        ry_o,
        PI * 0.5,
        -0.82,
        2,
        Some(0.58),
    );
    outer.push(PathCmd::Line(leg_r_top.0, leg_r_top.1));
    outer.push(PathCmd::Line(leg_r_bot.0, leg_r_bot.1));
    outer.push(PathCmd::Line(leg_l_bot.0, leg_l_bot.1));
    outer.push(PathCmd::Line(leg_l_top.0, leg_l_top.1));
    outer.push(PathCmd::Line(x0 + v, mid_y));
    outer.push(PathCmd::Line(x0 + v, 0.0));
    outer.push(PathCmd::Close);

    let ry_i = (ry_o - h * 0.94).max(40.0);
    let rx_i = (rx_o - v * 0.92).max(40.0);
    let ix0 = x0 + v;
    let icx = bow_cx.max(ix0 + 10.0);
    let mut inner = Vec::with_capacity(8);
    inner.push(PathCmd::Move(ix0, mid_y + h * 0.94));
    inner.push(PathCmd::Line(icx, mid_y + h * 0.94));
    push_ellipse_arc(
        &mut inner,
        icx,
        cy,
        rx_i,
        ry_i,
        -PI * 0.5,
        PI * 0.5,
        2,
        Some(0.55),
    );
    inner.push(PathCmd::Line(ix0, cap - h * 0.94));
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

fn upper_v(w: f64, cap: f64, d: f64) -> Vec<MasterContour> {
    let lx = 58.0;
    let rx = w - 58.0;
    let cx = w * 0.5;
    let leg_x = d * 1.06;
    let apex_h = d * 0.56;
    vec![poly_contour(
        &[
            (lx, cap),
            (lx + leg_x, cap),
            (cx, d * 1.18),
            (rx - leg_x, cap),
            (rx, cap),
            (cx + apex_h, 0.0),
            (cx - apex_h, 0.0),
        ],
        true,
    )]
}

fn upper_w(w: f64, cap: f64, d: f64) -> Vec<MasterContour> {
    let lx = 56.0;
    let rx = w - 56.0;
    let cx = w * 0.5;
    let dw = d * 0.92;
    let q1 = lx + (rx - lx) * 0.27;
    let q3 = lx + (rx - lx) * 0.73;
    let peak_y = cap * 0.88;
    vec![poly_contour(
        &[
            (lx, cap),
            (lx + dw, cap),
            (q1 + dw * 0.14, dw * 1.30),
            (cx - dw * 0.42, peak_y),
            (cx + dw * 0.42, peak_y),
            (q3 - dw * 0.14, dw * 1.30),
            (rx - dw, cap),
            (rx, cap),
            (q3 + dw * 0.42, 0.0),
            (q3 - dw * 0.42, 0.0),
            (cx, peak_y - dw * 1.50),
            (q1 + dw * 0.42, 0.0),
            (q1 - dw * 0.42, 0.0),
        ],
        true,
    )]
}

fn upper_y(w: f64, cap: f64, v: f64, d: f64) -> Vec<MasterContour> {
    let lx = 64.0;
    let rx = w - 64.0;
    let cx = w * 0.5;
    let sx0 = cx - v * 0.5;
    let sx1 = cx + v * 0.5;
    let fork_y = cap * 0.42;
    let in_fork_y = fork_y + d * 0.92;
    let leg_x = d * 1.06;
    vec![poly_contour(
        &[
            (sx0, 0.0),
            (sx0, fork_y),
            (lx, cap),
            (lx + leg_x, cap),
            (cx, in_fork_y),
            (rx - leg_x, cap),
            (rx, cap),
            (sx1, fork_y),
            (sx1, 0.0),
        ],
        true,
    )]
}

fn upper_z(x0: f64, x1: f64, cap: f64, h: f64, d: f64) -> Vec<MasterContour> {
    let diag_l = line_intersect(
        (x0, h),
        (x1 - d * 1.10, cap - h),
        (0.0, cap - h),
        (x1 + 100.0, cap - h),
    );
    let diag_r = line_intersect((x0 + d * 1.10, h), (x1, cap - h), (0.0, h), (x1 + 100.0, h));
    vec![poly_contour(
        &[
            (x0, 0.0),
            (x0, h),
            diag_l,
            (x0, cap - h),
            (x0, cap),
            (x1, cap),
            (x1, cap - h),
            diag_r,
            (x1, h),
            (x1, 0.0),
        ],
        true,
    )]
}
