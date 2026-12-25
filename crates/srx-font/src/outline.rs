//! TrueType quadratic Bezier contour engine and winding normalizer.

use std::f64::consts::PI;

/// Canonical design grid units per em.
pub const UPEM: i16 = 2048;
/// Typographic ascender in font units.
pub const ASCENDER: i16 = 1900;
/// Typographic descender in font units.
pub const DESCENDER: i16 = -500;
/// Line gap in font units.
pub const LINE_GAP: i16 = 0;
/// Capital letter height.
pub const CAP_HEIGHT: i16 = 1460;
/// Lowercase x-height.
pub const X_HEIGHT: i16 = 1080;
/// Optical overshoot for rounded bowls past baseline, x-height, and cap-height.
pub const OVERSHOOT: i16 = 22;
/// Strict monospace single-cell advance width.
pub const MONO_ADVANCE: u16 = 1200;
/// Normal-width Nerd Font icon advance width (1.5x mono cell).
pub const NORMAL_ICON_ADVANCE: u16 = 1800;
/// Horizontal shear tangent for -9.5 degree italic slant (`tan(9.5°)`).
pub const ITALIC_SLANT_TAN: f64 = 0.167_342_607_0;

/// Four control points `(p0, p1, p2, p3)` describing one cubic Bezier segment.
pub type CubicSegment = ((f64, f64), (f64, f64), (f64, f64), (f64, f64));

/// Single TrueType contour point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub x: i16,
    pub y: i16,
    pub on_curve: bool,
}

impl Point {
    #[must_use]
    pub const fn on(x: i16, y: i16) -> Self {
        Self {
            x,
            y,
            on_curve: true,
        }
    }

    #[must_use]
    pub const fn off(x: i16, y: i16) -> Self {
        Self {
            x,
            y,
            on_curve: false,
        }
    }
}

/// Closed quadratic Bezier contour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contour(pub Vec<Point>);

impl Contour {
    /// Computes twice the signed polygon area in Y-up coordinates.
    /// Negative area indicates clockwise winding (TrueType outer contour).
    /// Positive area indicates counter-clockwise winding (TrueType inner hole).
    #[must_use]
    pub fn signed_area_2x(&self) -> f64 {
        let n = self.0.len();
        if n < 3 {
            return 0.0;
        }
        let mut sum = 0.0_f64;
        for i in 0..n {
            let p0 = self.0[i];
            let p1 = self.0[(i + 1) % n];
            sum += f64::from(p0.x) * f64::from(p1.y) - f64::from(p1.x) * f64::from(p0.y);
        }
        sum
    }

    /// Reverses point order so winding matches outer (clockwise) or inner (counter-clockwise).
    pub fn ensure_winding(&mut self, clockwise: bool) {
        let area = self.signed_area_2x();
        let is_cw = area < 0.0;
        if area.abs() > f64::EPSILON && is_cw != clockwise {
            self.0.reverse();
        }
    }
}

/// Axis-aligned glyph bounding box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BBox {
    pub x_min: i16,
    pub y_min: i16,
    pub x_max: i16,
    pub y_max: i16,
}

/// Complete vector glyph outline in TrueType quadratic coordinates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlyphOutline {
    pub contours: Vec<Contour>,
}

impl GlyphOutline {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            contours: Vec::new(),
        }
    }

    /// Computes tight bounding box across all contour points.
    #[must_use]
    pub fn bbox(&self) -> BBox {
        let mut x_min = i16::MAX;
        let mut y_min = i16::MAX;
        let mut x_max = i16::MIN;
        let mut y_max = i16::MIN;
        let mut any = false;
        for contour in &self.contours {
            for p in &contour.0 {
                any = true;
                x_min = x_min.min(p.x);
                y_min = y_min.min(p.y);
                x_max = x_max.max(p.x);
                y_max = y_max.max(p.y);
            }
        }
        if !any {
            BBox {
                x_min: 0,
                y_min: 0,
                x_max: 0,
                y_max: 0,
            }
        } else {
            BBox {
                x_min,
                y_min,
                x_max,
                y_max,
            }
        }
    }

    pub fn push_contour(&mut self, mut contour: Contour, clockwise: bool) {
        if contour.0.len() >= 3 {
            contour.ensure_winding(clockwise);
            self.contours.push(contour);
        }
    }

    pub fn merge(&mut self, mut other: Self) {
        self.contours.append(&mut other.contours);
    }

    /// Applies horizontal oblique shear for italic styles around `pivot_y`.
    pub fn shear_italic(&mut self, slant_tan: f64, pivot_y: f64) {
        if !slant_tan.is_finite() || !pivot_y.is_finite() {
            return;
        }
        for contour in &mut self.contours {
            for p in &mut contour.0 {
                let x = f64::from(p.x) + (f64::from(p.y) - pivot_y) * slant_tan;
                p.x = round_i16(x);
            }
        }
    }

    /// Applies affine scale and translation, clamping to `i16`.
    pub fn scale_and_translate(&mut self, sx: f64, sy: f64, dx: f64, dy: f64) {
        if !sx.is_finite() || !sy.is_finite() || !dx.is_finite() || !dy.is_finite() {
            return;
        }
        for contour in &mut self.contours {
            for p in &mut contour.0 {
                p.x = round_i16(f64::from(p.x) * sx + dx);
                p.y = round_i16(f64::from(p.y) * sy + dy);
            }
        }
    }

    /// Uniformly scales coordinates to fit a target `UPEM`.
    #[must_use]
    pub fn scaled_to_upem(&self, target_upem: u16) -> Self {
        let ratio = f64::from(target_upem) / f64::from(UPEM);
        let mut out = self.clone();
        out.scale_and_translate(ratio, ratio, 0.0, 0.0);
        out
    }

    /// Centers outline horizontally inside `target_advance` without distorting aspect ratio.
    pub fn center_in_advance(&mut self, target_advance: u16) {
        let b = self.bbox();
        if b.x_max <= b.x_min {
            return;
        }
        let current_center = (f64::from(b.x_min) + f64::from(b.x_max)) * 0.5;
        let dx = f64::from(target_advance) * 0.5 - current_center;
        self.scale_and_translate(1.0, 1.0, dx, 0.0);
    }

    /// Fits outline cleanly inside a box `(x0..x1, y0..y1)` preserving aspect ratio.
    pub fn fit_in_box(&mut self, x0: f64, y0: f64, x1: f64, y1: f64) {
        if !x0.is_finite() || !y0.is_finite() || !x1.is_finite() || !y1.is_finite() {
            return;
        }
        let tw = x1 - x0;
        let th = y1 - y0;
        if tw <= 0.0 || th <= 0.0 {
            return;
        }
        let b = self.bbox();
        let w = f64::from(b.x_max) - f64::from(b.x_min);
        let h = f64::from(b.y_max) - f64::from(b.y_min);
        if w <= 1.0 && h <= 1.0 {
            return;
        }
        let sx = if w > 1.0 { tw / w } else { th / h };
        let sy = if h > 1.0 { th / h } else { tw / w };
        let s = sx.min(sy);
        let cx = (f64::from(b.x_min) + f64::from(b.x_max)) * 0.5;
        let cy = (f64::from(b.y_min) + f64::from(b.y_max)) * 0.5;
        let tcx = (x0 + x1) * 0.5;
        let tcy = (y0 + y1) * 0.5;
        self.scale_and_translate(s, s, tcx - cx * s, tcy - cy * s);
    }

    /// Adds a filled axis-aligned rectangle contour.
    pub fn add_rect(&mut self, x0: f64, y0: f64, x1: f64, y1: f64, clockwise: bool) {
        let (lx, rx) = if x0 <= x1 { (x0, x1) } else { (x1, x0) };
        let (by, ty) = if y0 <= y1 { (y0, y1) } else { (y1, y0) };
        if (rx - lx).abs() < 1.0 || (ty - by).abs() < 1.0 {
            return;
        }
        let pts = vec![
            Point::on(round_i16(lx), round_i16(by)),
            Point::on(round_i16(lx), round_i16(ty)),
            Point::on(round_i16(rx), round_i16(ty)),
            Point::on(round_i16(rx), round_i16(by)),
        ];
        self.push_contour(Contour(pts), clockwise);
    }

    /// Adds a filled rounded rectangle using quadratic Bezier corner arcs.
    pub fn add_rounded_rect(
        &mut self,
        x0: f64,
        y0: f64,
        x1: f64,
        y1: f64,
        r: f64,
        clockwise: bool,
    ) {
        let (lx, rx) = if x0 <= x1 { (x0, x1) } else { (x1, x0) };
        let (by, ty) = if y0 <= y1 { (y0, y1) } else { (y1, y0) };
        let rad = r.max(0.0).min((rx - lx) * 0.5).min((ty - by) * 0.5);
        if rad < 2.0 {
            self.add_rect(lx, by, rx, ty, clockwise);
            return;
        }
        let pts = vec![
            Point::on(round_i16(lx + rad), round_i16(by)),
            Point::off(round_i16(lx), round_i16(by)),
            Point::on(round_i16(lx), round_i16(by + rad)),
            Point::on(round_i16(lx), round_i16(ty - rad)),
            Point::off(round_i16(lx), round_i16(ty)),
            Point::on(round_i16(lx + rad), round_i16(ty)),
            Point::on(round_i16(rx - rad), round_i16(ty)),
            Point::off(round_i16(rx), round_i16(ty)),
            Point::on(round_i16(rx), round_i16(ty - rad)),
            Point::on(round_i16(rx), round_i16(by + rad)),
            Point::off(round_i16(rx), round_i16(by)),
            Point::on(round_i16(rx - rad), round_i16(by)),
        ];
        self.push_contour(Contour(pts), clockwise);
    }

    /// Adds a smooth 8-segment quadratic Bezier ellipse contour.
    pub fn add_ellipse(&mut self, cx: f64, cy: f64, rx: f64, ry: f64, clockwise: bool) {
        if rx < 1.0 || ry < 1.0 {
            return;
        }
        const SEGMENTS: usize = 8;
        const INV_COS_HALF: f64 = 1.082_392_200_292_394; // 1.0 / cos(PI / 8)
        let step = 2.0 * PI / (SEGMENTS as f64);
        let mut pts = Vec::with_capacity(SEGMENTS * 2);
        for i in 0..SEGMENTS {
            let a0 = (i as f64) * step;
            let am = a0 + step * 0.5;
            let ang = -a0;
            let x = cx + rx * crate::math::cos(ang);
            let y = cy + ry * crate::math::sin(ang);
            pts.push(Point::on(round_i16(x), round_i16(y)));
            let ctrl_ang = -am;
            let cx_p = cx + rx * INV_COS_HALF * crate::math::cos(ctrl_ang);
            let cy_p = cy + ry * INV_COS_HALF * crate::math::sin(ctrl_ang);
            pts.push(Point::off(round_i16(cx_p), round_i16(cy_p)));
        }
        self.push_contour(Contour(pts), clockwise);
    }

    /// Adds a circle contour.
    pub fn add_circle(&mut self, cx: f64, cy: f64, r: f64, clockwise: bool) {
        self.add_ellipse(cx, cy, r, r, clockwise);
    }

    /// Adds an elliptical annular ring (outer clockwise ellipse + inner counter-clockwise hole).
    pub fn add_ellipse_ring(
        &mut self,
        cx: f64,
        cy: f64,
        outer_rx: f64,
        outer_ry: f64,
        inner_rx: f64,
        inner_ry: f64,
    ) {
        self.add_ellipse(cx, cy, outer_rx, outer_ry, true);
        if inner_rx >= 1.0 && inner_ry >= 1.0 {
            self.add_ellipse(cx, cy, inner_rx, inner_ry, false);
        }
    }

    /// Adds an annular ring (outer clockwise circle + inner counter-clockwise hole).
    pub fn add_ring(&mut self, cx: f64, cy: f64, outer_r: f64, inner_r: f64) {
        self.add_ellipse_ring(cx, cy, outer_r, outer_r, inner_r, inner_r);
    }

    /// Adds a filled polygon contour from `(x, y)` vertices.
    pub fn add_polygon(&mut self, vertices: &[(f64, f64)], clockwise: bool) {
        if vertices.len() < 3 {
            return;
        }
        let pts = vertices
            .iter()
            .map(|&(x, y)| Point::on(round_i16(x), round_i16(y)))
            .collect();
        self.push_contour(Contour(pts), clockwise);
    }

    /// Expands a single thick segment from `p0` to `p1` into a flat-ended filled quadrilateral.
    pub fn add_stroke_segment(&mut self, x0: f64, y0: f64, x1: f64, y1: f64, width: f64) {
        if !x0.is_finite()
            || !y0.is_finite()
            || !x1.is_finite()
            || !y1.is_finite()
            || !width.is_finite()
            || width <= 0.0
        {
            return;
        }
        let dx = x1 - x0;
        let dy = y1 - y0;
        let len = (dx * dx + dy * dy).sqrt();
        let hw = width * 0.5;
        if len < 1.0 {
            self.add_circle(x0, y0, hw.max(1.0), true);
            return;
        }
        let nx = -dy / len * hw;
        let ny = dx / len * hw;
        let verts = [
            (x0 + nx, y0 + ny),
            (x1 + nx, y1 + ny),
            (x1 - nx, y1 - ny),
            (x0 - nx, y0 - ny),
        ];
        self.add_polygon(&verts, true);
    }

    /// Expands an open or closed polyline into continuous quadratic-Bezier ribbon contour(s)
    /// with miter/bevel joins and round end caps (zero per-vertex circle overlaps).
    pub fn add_stroke_polyline(&mut self, pts: &[(f64, f64)], width: f64, closed: bool) {
        let mut clean: Vec<(f64, f64)> = Vec::with_capacity(pts.len());
        for &p in pts {
            if let Some(&prev) = clean.last() {
                let d2 = (p.0 - prev.0) * (p.0 - prev.0) + (p.1 - prev.1) * (p.1 - prev.1);
                if d2 < 0.25 {
                    continue;
                }
            }
            clean.push(p);
        }
        if closed && clean.len() >= 2 {
            let first = clean[0];
            let last = clean[clean.len() - 1];
            let d2 =
                (last.0 - first.0) * (last.0 - first.0) + (last.1 - first.1) * (last.1 - first.1);
            if d2 < 0.25 {
                clean.pop();
            }
        }
        if clean.is_empty() {
            return;
        }
        let hw = (width * 0.5).max(1.0);
        if clean.len() == 1 {
            self.add_circle(clean[0].0, clean[0].1, hw, true);
            return;
        }
        if closed && clean.len() == 2 {
            self.add_stroke_polyline(&clean, width, false);
            return;
        }

        if closed {
            // Normalize centerline to CW so left normal (-ty, tx) points outward in Y-up coords.
            let area2 = signed_poly_area_2x(&clean);
            if area2 > 0.0 {
                clean.reverse();
            }
            let n = clean.len();
            let mut normals: Vec<(f64, f64)> = Vec::with_capacity(n);
            for i in 0..n {
                let a = clean[i];
                let b = clean[(i + 1) % n];
                let dx = b.0 - a.0;
                let dy = b.1 - a.1;
                let len = (dx * dx + dy * dy).sqrt().max(1e-6);
                normals.push((-dy / len, dx / len));
            }
            let mut outer = Vec::with_capacity(n * 2);
            let mut inner = Vec::with_capacity(n * 2);
            for i in 0..n {
                let prev_n = normals[(i + n - 1) % n];
                let next_n = normals[i];
                push_offset_join(&mut outer, clean[i], prev_n, next_n, hw);
                push_offset_join(
                    &mut inner,
                    clean[i],
                    (-next_n.0, -next_n.1),
                    (-prev_n.0, -prev_n.1),
                    hw,
                );
            }
            // Inner loop was generated in CW vertex order with inward normals; keep reverse winding check.
            self.push_contour(Contour(outer), true);
            let inner_c = Contour(inner);
            if inner_c.signed_area_2x().abs() > 400.0 && (inner_c.signed_area_2x() < 0.0) {
                self.push_contour(inner_c, false);
            }
            return;
        }

        // Open polyline: single CW contour (left side forward + end cap + right side back + start cap).
        let seg_count = clean.len() - 1;
        let mut normals: Vec<(f64, f64)> = Vec::with_capacity(seg_count);
        for i in 0..seg_count {
            let dx = clean[i + 1].0 - clean[i].0;
            let dy = clean[i + 1].1 - clean[i].1;
            let len = (dx * dx + dy * dy).sqrt().max(1e-6);
            normals.push((-dy / len, dx / len));
        }

        let mut contour = Vec::with_capacity(clean.len() * 2 + 12);
        let n_first = normals[0];
        let n_last = normals[seg_count - 1];

        contour.push(Point::on(
            round_i16(clean[0].0 + n_first.0 * hw),
            round_i16(clean[0].1 + n_first.1 * hw),
        ));
        for i in 1..seg_count {
            push_offset_join(&mut contour, clean[i], normals[i - 1], normals[i], hw);
        }
        // End round cap from +n_last around tangent +t_last to -n_last.
        let end_tip = (n_last.1, -n_last.0);
        push_round_cap(&mut contour, clean[seg_count], n_last, end_tip, hw);

        for i in (1..seg_count).rev() {
            let rn0 = (-normals[i].0, -normals[i].1);
            let rn1 = (-normals[i - 1].0, -normals[i - 1].1);
            push_offset_join(&mut contour, clean[i], rn0, rn1, hw);
        }
        // Start round cap from -n_first around tangent -t_first to +n_first.
        let start_neg_n = (-n_first.0, -n_first.1);
        let start_tip = (-n_first.1, n_first.0);
        push_round_cap(&mut contour, clean[0], start_neg_n, start_tip, hw);

        self.push_contour(Contour(contour), true);
    }

    /// Adds a smooth quadratic-Bezier stroked arc centered at `(cx, cy)` with angles in radians.
    #[allow(clippy::too_many_arguments)]
    pub fn add_stroke_arc(
        &mut self,
        cx: f64,
        cy: f64,
        rx: f64,
        ry: f64,
        start_rad: f64,
        end_rad: f64,
        width: f64,
        _segments: usize,
    ) {
        let hw = (width * 0.5).max(1.0);
        let sweep = end_rad - start_rad;
        if sweep.abs() < 1e-4 {
            return;
        }
        if sweep.abs() >= 2.0 * PI - 1e-3 {
            self.add_ellipse_ring(
                cx,
                cy,
                rx + hw,
                ry + hw,
                (rx - hw).max(0.0),
                (ry - hw).max(0.0),
            );
            return;
        }

        let steps = ((sweep.abs() / (PI * 0.25)).ceil() as usize).max(1);
        let dt = sweep / (steps as f64);
        let inv_cos = 1.0 / crate::math::cos(dt * 0.5);
        let orx = rx + hw;
        let ory = ry + hw;
        let irx = (rx - hw).max(1.0);
        let iry = (ry - hw).max(1.0);

        let mut pts = Vec::with_capacity(steps * 4 + 12);
        // Outer arc from start_rad to end_rad using exact quadratic Bezier control points.
        for i in 0..steps {
            let a0 = start_rad + (i as f64) * dt;
            let am = a0 + dt * 0.5;
            pts.push(Point::on(
                round_i16(cx + orx * crate::math::cos(a0)),
                round_i16(cy + ory * crate::math::sin(a0)),
            ));
            pts.push(Point::off(
                round_i16(cx + orx * inv_cos * crate::math::cos(am)),
                round_i16(cy + ory * inv_cos * crate::math::sin(am)),
            ));
        }

        // End round cap from outer(end_rad) around tangent dir to inner(end_rad).
        let sign = if sweep >= 0.0 { 1.0 } else { -1.0 };
        let ec = crate::math::cos(end_rad);
        let es = crate::math::sin(end_rad);
        let e_mid = (cx + rx * ec, cy + ry * es);
        let e_n = (ec, es);
        let e_t = (-es * sign, ec * sign);
        push_round_cap(&mut pts, e_mid, e_n, e_t, hw);

        // Inner arc back from end_rad to start_rad.
        for i in 0..steps {
            let a0 = end_rad - (i as f64) * dt;
            let am = a0 - dt * 0.5;
            pts.push(Point::on(
                round_i16(cx + irx * crate::math::cos(a0)),
                round_i16(cy + iry * crate::math::sin(a0)),
            ));
            pts.push(Point::off(
                round_i16(cx + irx * inv_cos * crate::math::cos(am)),
                round_i16(cy + iry * inv_cos * crate::math::sin(am)),
            ));
        }

        // Start round cap from inner(start_rad) around -tangent dir back to outer(start_rad).
        let sc = crate::math::cos(start_rad);
        let ss = crate::math::sin(start_rad);
        let s_mid = (cx + rx * sc, cy + ry * ss);
        let s_n = (-sc, -ss);
        let s_t = (ss * sign, -sc * sign);
        push_round_cap(&mut pts, s_mid, s_n, s_t, hw);

        self.push_contour(Contour(pts), true);
    }

    /// Adds a hollow stroked rectangle frame (outer CW + inner CCW).
    pub fn add_stroke_rect(&mut self, x0: f64, y0: f64, x1: f64, y1: f64, width: f64) {
        let (lx, rx) = if x0 <= x1 { (x0, x1) } else { (x1, x0) };
        let (by, ty) = if y0 <= y1 { (y0, y1) } else { (y1, y0) };
        let hw = width * 0.5;
        self.add_rect(lx - hw, by - hw, rx + hw, ty + hw, true);
        if (rx - lx) > width + 2.0 && (ty - by) > width + 2.0 {
            self.add_rect(lx + hw, by + hw, rx - hw, ty - hw, false);
        }
    }

    /// Adds a flat-ended vertical stem centered at `x_center`.
    pub fn add_vstem(&mut self, x_center: f64, y0: f64, y1: f64, thickness: f64) {
        let hw = thickness * 0.5;
        self.add_rect(x_center - hw, y0, x_center + hw, y1, true);
    }

    /// Adds a flat-ended horizontal bar centered at `y_center`.
    pub fn add_hbar(&mut self, x0: f64, x1: f64, y_center: f64, thickness: f64) {
        let hh = thickness * 0.5;
        self.add_rect(x0, y_center - hh, x1, y_center + hh, true);
    }

    /// Adds an optical-contrast elliptical ring with independent vertical stem and horizontal bar thicknesses.
    pub fn add_oval_ring(&mut self, cx: f64, cy: f64, rx: f64, ry: f64, v_stem: f64, h_bar: f64) {
        self.add_ellipse_ring(
            cx,
            cy,
            rx,
            ry,
            (rx - v_stem).max(20.0),
            (ry - h_bar).max(20.0),
        );
    }

    /// Adds a modern C1-continuous Swiss/coding squircle ring (outer CW + inner CCW)
    /// using 8-segment quadratic Beziers with exact on-curve extrema for TrueType hinting.
    #[allow(clippy::too_many_arguments)]
    pub fn add_squircle_ring(
        &mut self,
        cx: f64,
        cy: f64,
        rx: f64,
        ry: f64,
        v_stem: f64,
        h_bar: f64,
        flatness: f64,
    ) {
        let f = flatness.clamp(0.0, 0.45);
        let m_out = (std::f64::consts::FRAC_1_SQRT_2 + f * 0.24).min(0.84);
        let m_in = (std::f64::consts::FRAC_1_SQRT_2 + f * 0.16).min(0.80);
        self.add_squircle(cx, cy, rx, ry, m_out, true);
        let irx = (rx - v_stem).max(20.0);
        let iry = (ry - h_bar).max(20.0);
        if irx >= 20.0 && iry >= 20.0 {
            self.add_squircle(cx, cy, irx, iry, m_in, false);
        }
    }

    /// Adds a single closed C1-continuous superellipse contour parameterized by diagonal `m`.
    fn add_squircle(&mut self, cx: f64, cy: f64, rx: f64, ry: f64, m: f64, clockwise: bool) {
        if rx < 1.0 || ry < 1.0 {
            return;
        }
        let c = 2.0 * m - 1.0;
        let pts = vec![
            Point::on(round_i16(cx + rx), round_i16(cy)),
            Point::off(round_i16(cx + rx), round_i16(cy - ry * c)),
            Point::on(round_i16(cx + rx * m), round_i16(cy - ry * m)),
            Point::off(round_i16(cx + rx * c), round_i16(cy - ry)),
            Point::on(round_i16(cx), round_i16(cy - ry)),
            Point::off(round_i16(cx - rx * c), round_i16(cy - ry)),
            Point::on(round_i16(cx - rx * m), round_i16(cy - ry * m)),
            Point::off(round_i16(cx - rx), round_i16(cy - ry * c)),
            Point::on(round_i16(cx - rx), round_i16(cy)),
            Point::off(round_i16(cx - rx), round_i16(cy + ry * c)),
            Point::on(round_i16(cx - rx * m), round_i16(cy + ry * m)),
            Point::off(round_i16(cx - rx * c), round_i16(cy + ry)),
            Point::on(round_i16(cx), round_i16(cy + ry)),
            Point::off(round_i16(cx + rx * c), round_i16(cy + ry)),
            Point::on(round_i16(cx + rx * m), round_i16(cy + ry * m)),
            Point::off(round_i16(cx + rx), round_i16(cy + ry * c)),
        ];
        self.push_contour(Contour(pts), clockwise);
    }

    /// Expands an open polyline into a continuous ribbon contour with miter/bevel joins
    /// and crisp perpendicular flat end caps (zero round-cap protrusion).
    pub fn add_stroke_polyline_flat(&mut self, pts: &[(f64, f64)], width: f64) {
        let mut clean: Vec<(f64, f64)> = Vec::with_capacity(pts.len());
        for &p in pts {
            if let Some(&prev) = clean.last() {
                let d2 = (p.0 - prev.0) * (p.0 - prev.0) + (p.1 - prev.1) * (p.1 - prev.1);
                if d2 < 0.25 {
                    continue;
                }
            }
            clean.push(p);
        }
        if clean.len() < 2 {
            return;
        }
        let hw = (width * 0.5).max(1.0);
        let seg_count = clean.len() - 1;
        let mut normals: Vec<(f64, f64)> = Vec::with_capacity(seg_count);
        for i in 0..seg_count {
            let dx = clean[i + 1].0 - clean[i].0;
            let dy = clean[i + 1].1 - clean[i].1;
            let len = (dx * dx + dy * dy).sqrt().max(1e-6);
            normals.push((-dy / len, dx / len));
        }

        let mut contour = Vec::with_capacity(clean.len() * 2 + 4);
        let n_first = normals[0];
        let n_last = normals[seg_count - 1];

        contour.push(Point::on(
            round_i16(clean[0].0 + n_first.0 * hw),
            round_i16(clean[0].1 + n_first.1 * hw),
        ));
        for i in 1..seg_count {
            push_offset_join(&mut contour, clean[i], normals[i - 1], normals[i], hw);
        }
        // Flat perpendicular end cap.
        contour.push(Point::on(
            round_i16(clean[seg_count].0 + n_last.0 * hw),
            round_i16(clean[seg_count].1 + n_last.1 * hw),
        ));
        contour.push(Point::on(
            round_i16(clean[seg_count].0 - n_last.0 * hw),
            round_i16(clean[seg_count].1 - n_last.1 * hw),
        ));
        for i in (1..seg_count).rev() {
            let rn0 = (-normals[i].0, -normals[i].1);
            let rn1 = (-normals[i - 1].0, -normals[i - 1].1);
            push_offset_join(&mut contour, clean[i], rn0, rn1, hw);
        }
        // Flat perpendicular start cap.
        contour.push(Point::on(
            round_i16(clean[0].0 - n_first.0 * hw),
            round_i16(clean[0].1 - n_first.1 * hw),
        ));
        self.push_contour(Contour(contour), true);
    }

    /// Adds a smooth quadratic-Bezier stroked arc with crisp perpendicular flat end cuts.
    #[allow(clippy::too_many_arguments)]
    pub fn add_stroke_arc_flat(
        &mut self,
        cx: f64,
        cy: f64,
        rx: f64,
        ry: f64,
        start_rad: f64,
        end_rad: f64,
        width: f64,
        _segments: usize,
    ) {
        let hw = (width * 0.5).max(1.0);
        let sweep = end_rad - start_rad;
        if sweep.abs() < 1e-4 {
            return;
        }
        if sweep.abs() >= 2.0 * PI - 1e-3 {
            self.add_ellipse_ring(
                cx,
                cy,
                rx + hw,
                ry + hw,
                (rx - hw).max(0.0),
                (ry - hw).max(0.0),
            );
            return;
        }

        let steps = ((sweep.abs() / (PI * 0.25)).ceil() as usize).max(1);
        let dt = sweep / (steps as f64);
        let inv_cos = 1.0 / crate::math::cos(dt * 0.5);
        let orx = rx + hw;
        let ory = ry + hw;
        let irx = (rx - hw).max(1.0);
        let iry = (ry - hw).max(1.0);

        let mut pts = Vec::with_capacity(steps * 4 + 4);
        for i in 0..steps {
            let a0 = start_rad + (i as f64) * dt;
            let am = a0 + dt * 0.5;
            pts.push(Point::on(
                round_i16(cx + orx * crate::math::cos(a0)),
                round_i16(cy + ory * crate::math::sin(a0)),
            ));
            pts.push(Point::off(
                round_i16(cx + orx * inv_cos * crate::math::cos(am)),
                round_i16(cy + ory * inv_cos * crate::math::sin(am)),
            ));
        }
        let ec = crate::math::cos(end_rad);
        let es = crate::math::sin(end_rad);
        pts.push(Point::on(
            round_i16(cx + orx * ec),
            round_i16(cy + ory * es),
        ));
        // Flat perpendicular cut to inner end.
        for i in 0..steps {
            let a0 = end_rad - (i as f64) * dt;
            let am = a0 - dt * 0.5;
            pts.push(Point::on(
                round_i16(cx + irx * crate::math::cos(a0)),
                round_i16(cy + iry * crate::math::sin(a0)),
            ));
            pts.push(Point::off(
                round_i16(cx + irx * inv_cos * crate::math::cos(am)),
                round_i16(cy + iry * inv_cos * crate::math::sin(am)),
            ));
        }
        let sc = crate::math::cos(start_rad);
        let ss = crate::math::sin(start_rad);
        pts.push(Point::on(
            round_i16(cx + irx * sc),
            round_i16(cy + iry * ss),
        ));

        self.push_contour(Contour(pts), true);
    }

    /// Samples a single cubic Bezier curve and strokes it with flat perpendicular end caps.
    pub fn add_cubic_ribbon_flat(
        &mut self,
        p0: (f64, f64),
        p1: (f64, f64),
        p2: (f64, f64),
        p3: (f64, f64),
        width: f64,
        steps: usize,
    ) {
        self.add_cubic_chain_flat(&[(p0, p1, p2, p3)], width, steps);
    }

    /// Concatenates chained cubic Bezier segments into a flat-capped continuous ribbon.
    pub fn add_cubic_chain_flat(
        &mut self,
        segments: &[CubicSegment],
        width: f64,
        steps_per_seg: usize,
    ) {
        if segments.is_empty() {
            return;
        }
        let n = steps_per_seg.max(8);
        let mut pts = Vec::with_capacity(segments.len() * n + 1);
        for (idx, &(p0, p1, p2, p3)) in segments.iter().enumerate() {
            let start_i = if idx == 0 { 0 } else { 1 };
            for i in start_i..=n {
                let t = (i as f64) / (n as f64);
                let mt = 1.0 - t;
                let mt2 = mt * mt;
                let t2 = t * t;
                let x =
                    mt2 * mt * p0.0 + 3.0 * mt2 * t * p1.0 + 3.0 * mt * t2 * p2.0 + t2 * t * p3.0;
                let y =
                    mt2 * mt * p0.1 + 3.0 * mt2 * t * p1.1 + 3.0 * mt * t2 * p2.1 + t2 * t * p3.1;
                pts.push((x, y));
            }
        }
        self.add_stroke_polyline_flat(&pts, width);
    }

    /// Samples a single cubic Bezier curve and strokes it as one continuous ribbon contour.
    pub fn add_cubic_ribbon(
        &mut self,
        p0: (f64, f64),
        p1: (f64, f64),
        p2: (f64, f64),
        p3: (f64, f64),
        width: f64,
        steps: usize,
    ) {
        self.add_cubic_chain(&[(p0, p1, p2, p3)], width, steps);
    }

    /// Concatenates chained cubic Bezier segments into one continuous ribbon contour with zero joint breaks.
    pub fn add_cubic_chain(&mut self, segments: &[CubicSegment], width: f64, steps_per_seg: usize) {
        if segments.is_empty() {
            return;
        }
        let n = steps_per_seg.max(8);
        let mut pts = Vec::with_capacity(segments.len() * n + 1);
        for (idx, &(p0, p1, p2, p3)) in segments.iter().enumerate() {
            let start_i = if idx == 0 { 0 } else { 1 };
            for i in start_i..=n {
                let t = (i as f64) / (n as f64);
                let mt = 1.0 - t;
                let mt2 = mt * mt;
                let t2 = t * t;
                let x =
                    mt2 * mt * p0.0 + 3.0 * mt2 * t * p1.0 + 3.0 * mt * t2 * p2.0 + t2 * t * p3.0;
                let y =
                    mt2 * mt * p0.1 + 3.0 * mt2 * t * p1.1 + 3.0 * mt * t2 * p2.1 + t2 * t * p3.1;
                pts.push((x, y));
            }
        }
        self.add_stroke_polyline(&pts, width, false);
    }
}

fn signed_poly_area_2x(pts: &[(f64, f64)]) -> f64 {
    let n = pts.len();
    if n < 3 {
        return 0.0;
    }
    let mut sum = 0.0_f64;
    for i in 0..n {
        let a = pts[i];
        let b = pts[(i + 1) % n];
        sum += a.0 * b.1 - b.0 * a.1;
    }
    sum
}

fn push_offset_join(out: &mut Vec<Point>, p: (f64, f64), n0: (f64, f64), n1: (f64, f64), hw: f64) {
    let dot = n0.0 * n1.0 + n0.1 * n1.1;
    if dot > 0.995 {
        out.push(Point::on(
            round_i16(p.0 + n1.0 * hw),
            round_i16(p.1 + n1.1 * hw),
        ));
        return;
    }
    let denom = 1.0 + dot;
    let mx = n0.0 + n1.0;
    let my = n0.1 + n1.1;
    if denom > 0.25 {
        let scale = hw / denom;
        out.push(Point::on(
            round_i16(p.0 + mx * scale),
            round_i16(p.1 + my * scale),
        ));
    } else {
        out.push(Point::on(
            round_i16(p.0 + n0.0 * hw),
            round_i16(p.1 + n0.1 * hw),
        ));
        let mlen = (mx * mx + my * my).sqrt().max(1e-6);
        let bevel = hw * 1.45 / mlen;
        out.push(Point::off(
            round_i16(p.0 + mx * bevel),
            round_i16(p.1 + my * bevel),
        ));
        out.push(Point::on(
            round_i16(p.0 + n1.0 * hw),
            round_i16(p.1 + n1.1 * hw),
        ));
    }
}

/// Appends a smooth 4-segment quadratic-Bezier 180-degree semicircle cap from `center + start_n * hw`
/// around `center + tip_dir * hw` to `center - start_n * hw` (<0.3% radial error).
fn push_round_cap(
    out: &mut Vec<Point>,
    center: (f64, f64),
    start_n: (f64, f64),
    tip_dir: (f64, f64),
    hw: f64,
) {
    const INV_COS_PI_8: f64 = 1.082_392_200_292_394; // 1.0 / cos(PI / 8)
    for q_idx in 0..4usize {
        let a0 = (q_idx as f64) * (PI * 0.25);
        let am = a0 + PI * 0.125;
        let ca0 = crate::math::cos(a0);
        let sa0 = crate::math::sin(a0);
        let cam = crate::math::cos(am);
        let sam = crate::math::sin(am);
        out.push(Point::on(
            round_i16(center.0 + (start_n.0 * ca0 + tip_dir.0 * sa0) * hw),
            round_i16(center.1 + (start_n.1 * ca0 + tip_dir.1 * sa0) * hw),
        ));
        out.push(Point::off(
            round_i16(center.0 + (start_n.0 * cam + tip_dir.0 * sam) * hw * INV_COS_PI_8),
            round_i16(center.1 + (start_n.1 * cam + tip_dir.1 * sam) * hw * INV_COS_PI_8),
        ));
    }
    out.push(Point::on(
        round_i16(center.0 - start_n.0 * hw),
        round_i16(center.1 - start_n.1 * hw),
    ));
}

/// Rounds `f64` half away from zero and clamps to `i16`.
#[must_use]
pub fn round_i16(v: f64) -> i16 {
    let r = if v >= 0.0 {
        (v + 0.5).floor()
    } else {
        (v - 0.5).ceil()
    };
    let clamped = r.clamp(f64::from(i16::MIN), f64::from(i16::MAX));
    clamped as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transforms_ignore_nonfinite_and_inverted_box_inputs() {
        let mut outline = GlyphOutline::empty();
        outline.add_rect(100.0, 100.0, 500.0, 700.0, true);
        let original = outline.clone();

        outline.fit_in_box(500.0, 100.0, 100.0, 700.0);
        outline.fit_in_box(0.0, 0.0, f64::NAN, 500.0);
        outline.shear_italic(f64::NAN, 500.0);
        outline.scale_and_translate(f64::INFINITY, 1.0, 0.0, 0.0);
        assert_eq!(outline, original);

        let mut stroke = GlyphOutline::empty();
        stroke.add_stroke_segment(0.0, 0.0, 100.0, 100.0, 0.0);
        stroke.add_stroke_segment(0.0, 0.0, 100.0, 100.0, -10.0);
        stroke.add_stroke_segment(0.0, 0.0, f64::NAN, 100.0, 10.0);
        assert!(stroke.contours.is_empty());
    }
}
