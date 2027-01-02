//! 3D math, fixed-timestep clock, deterministic `SplitMix64` PRNG, and color helpers.

/// Fixed 60 Hz simulation step in microseconds.
pub const TICK_US: u32 = 16_667;

/// Three-component float vector.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        Self::new(self.x + rhs.x, self.y + rhs.y, self.z + rhs.z)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        Self::new(self.x - rhs.x, self.y - rhs.y, self.z - rhs.z)
    }

    pub fn scale(self, s: f32) -> Self {
        Self::new(self.x * s, self.y * s, self.z * s)
    }

    pub fn dot(self, rhs: Self) -> f32 {
        self.x * rhs.x + self.y * rhs.y + self.z * rhs.z
    }

    pub fn cross(self, rhs: Self) -> Self {
        Self::new(
            self.y * rhs.z - self.z * rhs.y,
            self.z * rhs.x - self.x * rhs.z,
            self.x * rhs.y - self.y * rhs.x,
        )
    }

    pub fn len(self) -> f32 {
        self.dot(self).sqrt()
    }

    fn finite_or(self, fallback: Self) -> Self {
        if self.x.is_finite() && self.y.is_finite() && self.z.is_finite() {
            self
        } else {
            fallback
        }
    }

    pub fn normalize(self) -> Self {
        if !self.x.is_finite() || !self.y.is_finite() || !self.z.is_finite() {
            return Self::new(0.0, 1.0, 0.0);
        }
        let max_abs = self.x.abs().max(self.y.abs()).max(self.z.abs());
        if !max_abs.is_finite() || max_abs <= 1e-30 {
            return Self::new(0.0, 1.0, 0.0);
        }
        let scaled = self.scale(1.0 / max_abs);
        let l = scaled.len();
        if l.is_finite() && l > 1e-6 {
            scaled.scale(1.0 / l)
        } else {
            Self::new(0.0, 1.0, 0.0)
        }
    }

    pub fn to_array(self) -> [f32; 3] {
        [self.x, self.y, self.z]
    }
}

/// Column-major 4x4 transformation matrix matching GLSL ES 3.00 conventions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mat4(pub [f32; 16]);

impl Mat4 {
    pub const fn identity() -> Self {
        Self([
            1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
        ])
    }

    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: Self) -> Self {
        let mut out = [0.0f32; 16];
        for c in 0..4 {
            for r in 0..4 {
                out[c * 4 + r] = self.0[r] * rhs.0[c * 4]
                    + self.0[4 + r] * rhs.0[c * 4 + 1]
                    + self.0[8 + r] * rhs.0[c * 4 + 2]
                    + self.0[12 + r] * rhs.0[c * 4 + 3];
            }
        }
        Self(out)
    }

    pub const fn trs(t: [f32; 3], s: [f32; 3]) -> Self {
        Self([
            s[0], 0.0, 0.0, 0.0, 0.0, s[1], 0.0, 0.0, 0.0, 0.0, s[2], 0.0, t[0], t[1], t[2], 1.0,
        ])
    }

    pub fn trrs(t: [f32; 3], ry: f32, rx: f32, rz: f32, s: [f32; 3]) -> Self {
        Self::translation(t[0], t[1], t[2])
            .mul(Self::rotate_y(ry))
            .mul(Self::rotate_x(rx))
            .mul(Self::rotate_z(rz))
            .mul(Self::scale(s[0], s[1], s[2]))
    }

    pub const fn translation(x: f32, y: f32, z: f32) -> Self {
        Self::trs([x, y, z], [1.0; 3])
    }

    pub const fn scale(x: f32, y: f32, z: f32) -> Self {
        Self::trs([0.0; 3], [x, y, z])
    }

    pub fn rotate_x(a: f32) -> Self {
        if !a.is_finite() {
            return Self::identity();
        }
        let (s, c) = a.sin_cos();
        let mut m = Self::identity();
        m.0[5] = c;
        m.0[6] = s;
        m.0[9] = -s;
        m.0[10] = c;
        m
    }

    pub fn rotate_y(a: f32) -> Self {
        if !a.is_finite() {
            return Self::identity();
        }
        let (s, c) = a.sin_cos();
        let mut m = Self::identity();
        m.0[0] = c;
        m.0[2] = -s;
        m.0[8] = s;
        m.0[10] = c;
        m
    }

    pub fn rotate_z(a: f32) -> Self {
        if !a.is_finite() {
            return Self::identity();
        }
        let (s, c) = a.sin_cos();
        let mut m = Self::identity();
        m.0[0] = c;
        m.0[1] = s;
        m.0[4] = -s;
        m.0[5] = c;
        m
    }

    pub fn perspective(fov_y_rad: f32, aspect: f32, near: f32, far: f32) -> Self {
        let safe_fov = if fov_y_rad.is_finite() {
            fov_y_rad.clamp(0.05, core::f32::consts::PI - 0.05)
        } else {
            0.96
        };
        let safe_aspect = if aspect.is_finite() {
            aspect.clamp(0.25, 8.0)
        } else {
            16.0 / 9.0
        };
        let safe_near = if near.is_finite() && near > 1e-4 {
            near
        } else {
            0.1
        };
        let safe_far = if far.is_finite() && far > safe_near + 1e-3 {
            far
        } else {
            safe_near + 100.0
        };
        let f = 1.0 / (safe_fov * 0.5).tan();
        let nf = 1.0 / (safe_near - safe_far);
        Self([
            f / safe_aspect,
            0.0,
            0.0,
            0.0,
            0.0,
            f,
            0.0,
            0.0,
            0.0,
            0.0,
            (safe_far + safe_near) * nf,
            -1.0,
            0.0,
            0.0,
            2.0 * safe_far * safe_near * nf,
            0.0,
        ])
    }

    pub fn ortho(left: f32, right: f32, bottom: f32, top: f32, near: f32, far: f32) -> Self {
        if !left.is_finite()
            || !right.is_finite()
            || !bottom.is_finite()
            || !top.is_finite()
            || !near.is_finite()
            || !far.is_finite()
            || (right - left).abs() < 1e-6
            || (top - bottom).abs() < 1e-6
            || (far - near).abs() < 1e-6
        {
            return Self::identity();
        }
        let lr = 1.0 / (right - left);
        let bt = 1.0 / (top - bottom);
        let nf = 1.0 / (far - near);
        Self([
            2.0 * lr,
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 * bt,
            0.0,
            0.0,
            0.0,
            0.0,
            -2.0 * nf,
            0.0,
            -(right + left) * lr,
            -(top + bottom) * bt,
            -(far + near) * nf,
            1.0,
        ])
    }

    pub fn look_at(eye: Vec3, target: Vec3, up: Vec3) -> Self {
        let eye = eye.finite_or(Vec3::new(0.0, 0.0, 1.0));
        let target = target.finite_or(Vec3::new(0.0, 0.0, 0.0));
        let up = up.finite_or(Vec3::new(0.0, 1.0, 0.0));
        let f = target.sub(eye).normalize();
        let raw_s = f.cross(up);
        let s = if raw_s.len().is_finite() && raw_s.len() > 1e-6 {
            raw_s.normalize()
        } else {
            let alt = if f.y.abs() < 0.9 {
                Vec3::new(0.0, 1.0, 0.0)
            } else {
                Vec3::new(0.0, 0.0, 1.0)
            };
            f.cross(alt).normalize()
        };
        let u = s.cross(f);
        let out = [
            s.x,
            u.x,
            -f.x,
            0.0,
            s.y,
            u.y,
            -f.y,
            0.0,
            s.z,
            u.z,
            -f.z,
            0.0,
            -s.dot(eye),
            -u.dot(eye),
            f.dot(eye),
            1.0,
        ];
        if out.iter().all(|v| v.is_finite()) {
            Self(out)
        } else {
            Self::identity()
        }
    }

    /// Build a world transform orienting local `+Y` along normalized `dir`.
    pub fn look_dir(pos: Vec3, dir: Vec3, scale: [f32; 3]) -> Self {
        let pos = pos.finite_or(Vec3::new(0.0, 0.0, 0.0));
        let scale = [
            if scale[0].is_finite() { scale[0] } else { 1.0 },
            if scale[1].is_finite() { scale[1] } else { 1.0 },
            if scale[2].is_finite() { scale[2] } else { 1.0 },
        ];
        let y = dir.normalize();
        let ref_up = if y.y.abs() < 0.92 {
            Vec3::new(0.0, 1.0, 0.0)
        } else {
            Vec3::new(1.0, 0.0, 0.0)
        };
        let x = ref_up.cross(y).normalize();
        let z = x.cross(y).normalize();
        let out = [
            x.x * scale[0],
            x.y * scale[0],
            x.z * scale[0],
            0.0,
            y.x * scale[1],
            y.y * scale[1],
            y.z * scale[1],
            0.0,
            z.x * scale[2],
            z.y * scale[2],
            z.z * scale[2],
            0.0,
            pos.x,
            pos.y,
            pos.z,
            1.0,
        ];
        if out.iter().all(|v| v.is_finite()) {
            Self(out)
        } else {
            Self::identity()
        }
    }

    /// Exact 4x4 matrix inverse via cofactors; returns identity if singular or non-finite.
    pub fn inverse(self) -> Self {
        let m = self.0;
        let a2323 = m[10] * m[15] - m[11] * m[14];
        let a1323 = m[9] * m[15] - m[11] * m[13];
        let a1223 = m[9] * m[14] - m[10] * m[13];
        let a0323 = m[8] * m[15] - m[11] * m[12];
        let a0223 = m[8] * m[14] - m[10] * m[12];
        let a0123 = m[8] * m[13] - m[9] * m[12];
        let a2313 = m[6] * m[15] - m[7] * m[14];
        let a1313 = m[5] * m[15] - m[7] * m[13];
        let a1213 = m[5] * m[14] - m[6] * m[13];
        let a2312 = m[6] * m[11] - m[7] * m[10];
        let a1312 = m[5] * m[11] - m[7] * m[9];
        let a1212 = m[5] * m[10] - m[6] * m[9];
        let a0313 = m[4] * m[15] - m[7] * m[12];
        let a0213 = m[4] * m[14] - m[6] * m[12];
        let a0312 = m[4] * m[11] - m[7] * m[8];
        let a0212 = m[4] * m[10] - m[6] * m[8];
        let a0113 = m[4] * m[13] - m[5] * m[12];
        let a0112 = m[4] * m[9] - m[5] * m[8];

        let det = m[0] * (m[5] * a2323 - m[6] * a1323 + m[7] * a1223)
            - m[1] * (m[4] * a2323 - m[6] * a0323 + m[7] * a0223)
            + m[2] * (m[4] * a1323 - m[5] * a0323 + m[7] * a0123)
            - m[3] * (m[4] * a1223 - m[5] * a0223 + m[6] * a0123);
        if !det.is_finite() || det.abs() < 1e-8 {
            return Self::identity();
        }
        let id = 1.0 / det;
        let out = [
            id * (m[5] * a2323 - m[6] * a1323 + m[7] * a1223),
            id * -(m[1] * a2323 - m[2] * a1323 + m[3] * a1223),
            id * (m[1] * a2313 - m[2] * a1313 + m[3] * a1213),
            id * -(m[1] * a2312 - m[2] * a1312 + m[3] * a1212),
            id * -(m[4] * a2323 - m[6] * a0323 + m[7] * a0223),
            id * (m[0] * a2323 - m[2] * a0323 + m[3] * a0223),
            id * -(m[0] * a2313 - m[2] * a0313 + m[3] * a0213),
            id * (m[0] * a2312 - m[2] * a0312 + m[3] * a0212),
            id * (m[4] * a1323 - m[5] * a0323 + m[7] * a0123),
            id * -(m[0] * a1323 - m[1] * a0323 + m[3] * a0123),
            id * (m[0] * a1313 - m[1] * a0313 + m[3] * a0113),
            id * -(m[0] * a1312 - m[1] * a0312 + m[3] * a0112),
            id * -(m[4] * a1223 - m[5] * a0223 + m[6] * a0123),
            id * (m[0] * a1223 - m[1] * a0223 + m[3] * a0123),
            id * -(m[0] * a1213 - m[1] * a0213 + m[2] * a0113),
            id * (m[0] * a1212 - m[1] * a0212 + m[2] * a0112),
        ];
        if out.iter().all(|v| v.is_finite()) {
            Self(out)
        } else {
            Self::identity()
        }
    }
}

/// Deterministic `SplitMix64` PRNG for daily seeds and procedural chunks.
#[derive(Debug, Clone, Copy)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    pub fn next_range(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        self.draw_index(bound)
    }

    /// Draw once for a nonempty collection, even if only one choice remains.
    pub(crate) fn draw_index(&mut self, bound: usize) -> usize {
        // Keep all seed bits until the result fits on wasm32.
        (self.next_u64() % bound as u64) as usize
    }
}

/// Format days since Unix epoch (`1970-01-01`) as `YYYY-MM-DD`.
pub fn format_utc_day(days: u32) -> String {
    let z = i64::from(days) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

/// Approximate linear-sRGB to Oklab conversion for CVD separation checks.
pub fn srgb_to_oklab(rgb: [f32; 3]) -> [f32; 3] {
    let lin = |c: f32| {
        let c = if c.is_finite() {
            c.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let (r, g, b) = (lin(rgb[0]), lin(rgb[1]), lin(rgb[2]));
    let l = (0.412_221_46 * r + 0.536_332_55 * g + 0.051_445_995 * b).cbrt();
    let m = (0.211_903_5 * r + 0.680_699_5 * g + 0.107_396_96 * b).cbrt();
    let s = (0.088_302_46 * r + 0.281_718_85 * g + 0.629_978_7 * b).cbrt();
    [
        0.210_454_26 * l + 0.793_617_8 * m - 0.004_072_047 * s,
        1.977_998_5 * l - 2.428_592_2 * m + 0.450_593_7 * s,
        0.025_904_037 * l + 0.782_771_77 * m - 0.808_675_77 * s,
    ]
}

/// Perceptual Oklab Euclidean distance (`ΔE_OK`) between two sRGB colors.
pub fn delta_e_ok(a: [f32; 3], b: [f32; 3]) -> f32 {
    let (la, lb) = (srgb_to_oklab(a), srgb_to_oklab(b));
    let dl = la[0] - lb[0];
    let da = la[1] - lb[1];
    let db = la[2] - lb[2];
    (dl * dl + da * da + db * db).sqrt()
}

/// Apply Machado 2009 severe protan/deutan/tritan simulation matrix (severity 1.0).
pub fn simulate_machado_deutan(rgb: [f32; 3]) -> [f32; 3] {
    let clean = |v: f32| {
        if v.is_finite() {
            v.clamp(0.0, 1.0)
        } else {
            0.0
        }
    };
    let r = clean(rgb[0]);
    let g = clean(rgb[1]);
    let b = clean(rgb[2]);
    [
        (0.367_322 * r + 0.860_646 * g - 0.227_968 * b).clamp(0.0, 1.0),
        (0.280_085 * r + 0.672_501 * g + 0.047_413 * b).clamp(0.0, 1.0),
        (-0.011_82 * r + 0.042_94 * g + 0.968_881 * b).clamp(0.0, 1.0),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_draws_match_full_width_remainders_and_preserve_rng_progress() {
        let mut rng = SplitMix64::new(20_818);
        let mut reference = rng;
        assert_eq!(rng.next_range(0), 0);
        assert_eq!(rng.next_range(1), 0);
        for bound in [1, 2, 3, 5, 6, 7, 8, 10, 12, 15, 100] {
            let expected = (reference.next_u64() % bound as u64) as usize;
            assert_eq!(rng.draw_index(bound), expected);
            if bound > 1 {
                let expected = (reference.next_u64() % bound as u64) as usize;
                assert_eq!(rng.next_range(bound), expected);
            }
        }
        assert_eq!(rng.next_u64(), reference.next_u64());
    }

    #[test]
    fn guards_non_finite_and_degenerate_vectors_matrices_and_colors() {
        let inf_norm = Vec3::new(f32::INFINITY, 0.0, 0.0).normalize();
        assert_eq!(inf_norm, Vec3::new(0.0, 1.0, 0.0));
        let nan_norm = Vec3::new(f32::NAN, 1.0, 0.0).normalize();
        assert_eq!(nan_norm, Vec3::new(0.0, 1.0, 0.0));

        for m in [
            Mat4::perspective(0.0, f32::INFINITY, 10.0, 10.0),
            Mat4::perspective(f32::NAN, f32::NAN, -1.0, -2.0),
            Mat4::ortho(1.0, 1.0, 0.0, 10.0, 0.0, 10.0),
            Mat4::ortho(f32::NAN, 1.0, 0.0, 1.0, 0.0, 1.0),
            Mat4::look_at(
                Vec3::new(0.0, 0.0, 0.0),
                Vec3::new(0.0, 5.0, 0.0),
                Vec3::new(0.0, 1.0, 0.0),
            ),
        ] {
            assert!(
                m.0.iter().all(|v| v.is_finite()),
                "non-finite matrix entry in {m:?}"
            );
        }

        let col = simulate_machado_deutan([f32::NAN, f32::INFINITY, -1.0]);
        assert!(col.iter().all(|v| v.is_finite()));
        assert!(delta_e_ok([f32::NAN, 0.5, 0.5], [0.2, 0.3, 0.4]).is_finite());
    }

    #[test]
    fn normalize_and_rotations_and_look_helpers_handle_extreme_and_non_finite_inputs() {
        let huge = Vec3::new(1e30, 0.0, 0.0).normalize();
        assert!((huge.x - 1.0).abs() < 1e-5 && huge.y.abs() < 1e-5 && huge.z.abs() < 1e-5);
        let tiny = Vec3::new(0.0, 0.0, 1e-25).normalize();
        assert!(tiny.x.abs() < 1e-5 && tiny.y.abs() < 1e-5 && (tiny.z - 1.0).abs() < 1e-5);

        assert_eq!(Mat4::rotate_x(f32::NAN), Mat4::identity());
        assert_eq!(Mat4::rotate_y(f32::INFINITY), Mat4::identity());
        assert_eq!(Mat4::rotate_z(f32::NEG_INFINITY), Mat4::identity());

        let m_at = Mat4::look_at(
            Vec3::new(f32::NAN, 1.0, 2.0),
            Vec3::new(0.0, f32::INFINITY, 0.0),
            Vec3::new(0.0, 1.0, f32::NAN),
        );
        assert!(m_at.0.iter().all(|v| v.is_finite()));

        let m_dir = Mat4::look_dir(
            Vec3::new(f32::INFINITY, 0.0, 0.0),
            Vec3::new(f32::NAN, f32::INFINITY, 0.0),
            [f32::NAN, 2.0, f32::INFINITY],
        );
        assert!(m_dir.0.iter().all(|v| v.is_finite()));
    }
}
