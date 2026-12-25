//! 3D math, fixed-timestep clock, deterministic `SplitMix64` PRNG, and CVD helpers.

/// Fixed 60 Hz simulation step in microseconds.
pub const TICK_US: u32 = 16_667;

/// Three-component vector.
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

    pub fn delta(self, rhs: Self) -> Self {
        Self::new(self.x - rhs.x, self.y - rhs.y, self.z - rhs.z)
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

    pub fn normalize(self) -> Self {
        if !self.x.is_finite() || !self.y.is_finite() || !self.z.is_finite() {
            return Self::new(0.0, 1.0, 0.0);
        }
        let len = (self.dot(self)).sqrt();
        if len.is_finite() && len > 1e-6 {
            Self::new(self.x / len, self.y / len, self.z / len)
        } else {
            Self::new(0.0, 1.0, 0.0)
        }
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

    pub fn combine(self, rhs: Self) -> Self {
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

    pub fn trrs(t: [f32; 3], ry: f32, rx: f32, s: [f32; 3]) -> Self {
        Self::translation(t[0], t[1], t[2])
            .combine(Self::rotate_y(ry))
            .combine(Self::rotate_x(rx))
            .combine(Self::scale(s[0], s[1], s[2]))
    }

    pub fn translation(x: f32, y: f32, z: f32) -> Self {
        let mut m = Self::identity();
        m.0[12] = x;
        m.0[13] = y;
        m.0[14] = z;
        m
    }

    pub fn scale(x: f32, y: f32, z: f32) -> Self {
        let mut m = Self::identity();
        m.0[0] = x;
        m.0[5] = y;
        m.0[10] = z;
        m
    }

    pub fn rotate_y(angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        let mut m = Self::identity();
        m.0[0] = c;
        m.0[2] = -s;
        m.0[8] = s;
        m.0[10] = c;
        m
    }

    pub fn rotate_x(angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        let mut m = Self::identity();
        m.0[5] = c;
        m.0[6] = s;
        m.0[9] = -s;
        m.0[10] = c;
        m
    }

    pub fn perspective(fov_y_rad: f32, aspect: f32, near: f32, far: f32) -> Self {
        let safe_fov = if fov_y_rad.is_finite()
            && fov_y_rad > 1e-4
            && fov_y_rad < core::f32::consts::PI - 1e-4
        {
            fov_y_rad
        } else {
            core::f32::consts::FRAC_PI_3
        };
        let safe_aspect = if aspect.is_finite() {
            aspect.max(0.1)
        } else {
            1.0
        };
        let safe_near = if near.is_finite() && near > 1e-4 {
            near
        } else {
            0.1
        };
        let safe_far = if far.is_finite() && far > safe_near + 1e-4 {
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

    pub fn look_at(eye: Vec3, target: Vec3, up: Vec3) -> Self {
        let f = target.delta(eye).normalize();
        let raw_s = f.cross(up);
        let raw_s_sq = raw_s.dot(raw_s);
        let s = if raw_s_sq.is_finite() && raw_s_sq > 1e-12 {
            raw_s.normalize()
        } else {
            let fallback_up = if f.y.abs() < 0.9 {
                Vec3::new(0.0, 1.0, 0.0)
            } else {
                Vec3::new(1.0, 0.0, 0.0)
            };
            f.cross(fallback_up).normalize()
        };
        let u = s.cross(f);
        Self([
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
        ])
    }
}

/// Deterministic `SplitMix64` PRNG for daily seeded gameplay.
#[derive(Debug, Clone, Copy)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn from_daily_seed(game_id: u32, utc_day: u32) -> Self {
        let mut s = (u64::from(game_id) << 32) ^ u64::from(utc_day) ^ 0x5352_585f_4152_4331;
        for b in b"srx-arcade:v1:cedar" {
            s = s
                .wrapping_add(u64::from(*b))
                .wrapping_mul(0xbf58_476d_1ce4_e5b9);
            s ^= s >> 29;
        }
        Self { state: s }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn next_u32_range(&mut self, bound: u32) -> u32 {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % u64::from(bound)) as u32
    }
}

/// Howard Hinnant's civil-from-days algorithm converting Unix epoch day to `(YYYY, MM, DD)`.
pub fn utc_day_to_ymd(days: u32) -> (i32, u32, u32) {
    let z = i64::from(days) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

/// Format Unix epoch day as `YYYY-MM-DD`.
pub fn format_utc_day(days: u32) -> String {
    let (y, m, d) = utc_day_to_ymd(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Convert sRGB channel (`0..=255`) to linear light (`0.0..=1.0`).
fn srgb_to_linear(c: u8) -> f32 {
    let v = f32::from(c) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// Convert linear RGB to OKLab `(L, a, b)` for perceptual distance checks.
pub fn rgb_to_oklab(rgb: [u8; 3]) -> [f32; 3] {
    let r = srgb_to_linear(rgb[0]);
    let g = srgb_to_linear(rgb[1]);
    let b = srgb_to_linear(rgb[2]);
    let l = (0.412_221_46 * r + 0.536_332_55 * g + 0.051_445_995 * b).cbrt();
    let m = (0.211_903_5 * r + 0.680_699_5 * g + 0.107_396_96 * b).cbrt();
    let s = (0.088_302_46 * r + 0.281_718_85 * g + 0.629_978_7 * b).cbrt();
    [
        0.210_454_26 * l + 0.793_617_8 * m - 0.004_072_047 * s,
        1.977_998_5 * l - 2.428_592_2 * m + 0.450_593_7 * s,
        0.025_904_037 * l + 0.782_771_77 * m - 0.808_675_77 * s,
    ]
}

/// Euclidean OKLab distance (`ΔE_OK`) between two sRGB colors.
pub fn delta_e_ok(a: [u8; 3], b: [u8; 3]) -> f32 {
    let la = rgb_to_oklab(a);
    let lb = rgb_to_oklab(b);
    let dl = la[0] - lb[0];
    let da = la[1] - lb[1];
    let db = la[2] - lb[2];
    (dl * dl + da * da + db * db).sqrt()
}

/// Apply approximate Machado protan/deutan matrix in linear RGB for CVD checks.
pub fn simulate_deutan(rgb: [u8; 3]) -> [u8; 3] {
    let r = srgb_to_linear(rgb[0]);
    let g = srgb_to_linear(rgb[1]);
    let b = srgb_to_linear(rgb[2]);
    let dr = (0.367 * r + 0.861 * g - 0.228 * b).clamp(0.0, 1.0);
    let dg = (0.280 * r + 0.673 * g + 0.047 * b).clamp(0.0, 1.0);
    let db = (-0.012 * r + 0.043 * g + 0.969 * b).clamp(0.0, 1.0);
    let enc = |v: f32| -> u8 {
        let s = if v <= 0.003_130_8 {
            v * 12.92
        } else {
            1.055 * v.powf(1.0 / 2.4) - 0.055
        };
        (s * 255.0).round().clamp(0.0, 255.0) as u8
    };
    [enc(dr), enc(dg), enc(db)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vec3_normalize_guards_overflow_and_non_finite_inputs() {
        let huge = Vec3::new(1e30, 1e30, 1e30).normalize();
        assert!(huge.x.is_finite() && huge.y.is_finite() && huge.z.is_finite());

        let nan_v = Vec3::new(f32::NAN, 1.0, 0.0).normalize();
        assert_eq!(nan_v, Vec3::new(0.0, 1.0, 0.0));

        let inf_v = Vec3::new(f32::INFINITY, 0.0, 0.0).normalize();
        assert_eq!(inf_v, Vec3::new(0.0, 1.0, 0.0));
    }

    #[test]
    fn perspective_stays_finite_for_degenerate_parameters() {
        let cases = [
            Mat4::perspective(0.0, 1.5, 0.1, 100.0),
            Mat4::perspective(core::f32::consts::PI, 1.5, 0.1, 100.0),
            Mat4::perspective(f32::NAN, f32::INFINITY, 1.0, 1.0),
            Mat4::perspective(1.0, 0.0, -5.0, -10.0),
        ];
        for mat in cases {
            assert!(
                mat.0.iter().all(|v| v.is_finite()),
                "perspective produced non-finite element: {:?}",
                mat.0
            );
            assert!(mat.0[0] > 0.0 && mat.0[5] > 0.0);
        }
    }

    #[test]
    fn look_at_remains_orthonormal_when_view_dir_matches_up() {
        let m = Mat4::look_at(
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 10.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
        );
        assert!(m.0.iter().all(|v| v.is_finite()));
        let up_len_sq = m.0[1] * m.0[1] + m.0[5] * m.0[5] + m.0[9] * m.0[9];
        assert!(
            (up_len_sq - 1.0).abs() < 1e-4,
            "up row degenerate: {up_len_sq}"
        );
    }
}
