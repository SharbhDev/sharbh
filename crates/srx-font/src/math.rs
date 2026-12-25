//! Pure-Rust deterministic IEEE-754 math helpers for cross-OS reproducible font builds.
//!
//! Avoids platform C `libm` transcendental differences (`sin`, `cos`, `tan`, `atan2`, `hypot`)
//! between Apple `libSystem`, glibc `libm`, and Windows UCRT so generated `.ttf` bytes match
//! bit-for-bit across macOS, Linux, and Windows.

use std::f64::consts::{FRAC_PI_2, FRAC_PI_4, FRAC_PI_6, PI};

const TAU: f64 = 2.0 * PI;
const SQRT_3: f64 = 1.732_050_807_568_877_2;
const TAN_PI_12: f64 = 2.0 - SQRT_3;

/// Evaluates `sin(r)` for `|r| <= pi/4` via degree-15 Taylor polynomial (error < 5e-17).
fn sin_poly(r: f64) -> f64 {
    let r2 = r * r;
    let p = ((((((-1.0 / 1_307_674_368_000.0) * r2 + 1.0 / 6_227_020_800.0) * r2
        - 1.0 / 39_916_800.0)
        * r2
        + 1.0 / 362_880.0)
        * r2
        - 1.0 / 5_040.0)
        * r2
        + 1.0 / 120.0)
        * r2
        - 1.0 / 6.0;
    r + r * r2 * p
}

/// Evaluates `cos(r)` for `|r| <= pi/4` via degree-16 Taylor polynomial (error < 2e-17).
fn cos_poly(r: f64) -> f64 {
    let r2 = r * r;
    let p = (((((((-1.0 / 20_922_789_888_000.0) * r2 + 1.0 / 87_178_291_200.0) * r2
        - 1.0 / 479_001_600.0)
        * r2
        + 1.0 / 3_628_800.0)
        * r2
        - 1.0 / 40_320.0)
        * r2
        + 1.0 / 720.0)
        * r2
        - 1.0 / 24.0)
        * r2
        + 0.5;
    1.0 - r2 * p
}

/// Quadrant-reduced deterministic `(sin(x), cos(x))`.
fn sin_cos(x: f64) -> (f64, f64) {
    if !x.is_finite() {
        return (f64::NAN, f64::NAN);
    }
    let wrapped = x % TAU;
    let k = (wrapped / FRAC_PI_2).round();
    let r = wrapped - k * FRAC_PI_2;
    let q = (k as i64).rem_euclid(4);
    let s = sin_poly(r);
    let c = cos_poly(r);
    match q {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

/// Deterministic pure-Rust `sin(x)` for reproducible outline geometry.
pub fn sin(x: f64) -> f64 {
    sin_cos(x).0
}

/// Deterministic pure-Rust `cos(x)` for reproducible outline geometry.
pub fn cos(x: f64) -> f64 {
    sin_cos(x).1
}

/// Deterministic pure-Rust `tan(x)` for reproducible outline geometry.
pub fn tan(x: f64) -> f64 {
    let (s, c) = sin_cos(x);
    s / c
}

/// Deterministic pure-Rust `atan(x)` using range reduction and degree-25 alternating series.
pub fn atan(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x < 0.0 {
        return -atan(-x);
    }
    if x > 1.0 {
        return FRAC_PI_2 - atan(1.0 / x);
    }
    if x > TAN_PI_12 {
        return FRAC_PI_6 + atan((x * SQRT_3 - 1.0) / (x + SQRT_3));
    }
    let t2 = x * x;
    let mut poly = 1.0 / 25.0;
    for k in (1..=12).rev() {
        let denom = (2 * k - 1) as f64;
        poly = 1.0 / denom - t2 * poly;
    }
    x * poly
}

/// Deterministic pure-Rust `atan2(y, x)` matching IEEE-754 quadrant semantics.
pub fn atan2(y: f64, x: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if y.is_infinite() && x.is_infinite() {
        let base = if x.is_sign_positive() {
            FRAC_PI_4
        } else {
            3.0 * FRAC_PI_4
        };
        return if y.is_sign_negative() { -base } else { base };
    }
    if x > 0.0 {
        atan(y / x)
    } else if x < 0.0 {
        if y >= 0.0 {
            atan(y / x) + PI
        } else {
            atan(y / x) - PI
        }
    } else if y > 0.0 {
        FRAC_PI_2
    } else if y < 0.0 {
        -FRAC_PI_2
    } else if x.is_sign_negative() {
        if y.is_sign_negative() { -PI } else { PI }
    } else {
        y
    }
}

/// Deterministic pure-Rust `hypot(x, y)` using scaled IEEE-754 `sqrt`.
pub fn hypot(x: f64, y: f64) -> f64 {
    let ax = x.abs();
    let ay = y.abs();
    if ax.is_infinite() || ay.is_infinite() {
        return f64::INFINITY;
    }
    if ax.is_nan() || ay.is_nan() {
        return f64::NAN;
    }
    let (a, b) = if ax >= ay { (ax, ay) } else { (ay, ax) };
    if a == 0.0 {
        return 0.0;
    }
    let r = b / a;
    a * (1.0 + r * r).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trig_matches_std_across_all_quadrants() {
        let angles = [
            -10.5,
            -TAU,
            -PI,
            -FRAC_PI_2,
            -FRAC_PI_6,
            -0.0,
            0.0,
            FRAC_PI_6,
            PI / 4.0,
            FRAC_PI_2,
            2.345,
            PI,
            4.567,
            TAU,
            10.5,
        ];
        for &a in &angles {
            assert!(
                (sin(a) - a.sin()).abs() < 1e-13,
                "sin({a}) drift: {} vs {}",
                sin(a),
                a.sin()
            );
            assert!(
                (cos(a) - a.cos()).abs() < 1e-13,
                "cos({a}) drift: {} vs {}",
                cos(a),
                a.cos()
            );
            if a.cos().abs() > 1e-6 {
                assert!(
                    (tan(a) - a.tan()).abs() < 1e-12,
                    "tan({a}) drift: {} vs {}",
                    tan(a),
                    a.tan()
                );
            }
        }
        for i in -100..=100 {
            let a = (i as f64) * 0.17;
            assert!((sin(a) - a.sin()).abs() < 1e-13);
            assert!((cos(a) - a.cos()).abs() < 1e-13);
        }
    }

    #[test]
    fn atan2_and_hypot_match_std() {
        let pairs = [
            (0.0, 1.0),
            (1.0, 1.0),
            (1.0, 0.0),
            (1.0, -1.0),
            (0.0, -1.0),
            (-1.0, -1.0),
            (-1.0, 0.0),
            (-1.0, 1.0),
            (0.3, 0.7),
            (3.0, 4.0),
            (1e200, 1e200),
            (1e-200, 1e-200),
            (0.0, 0.0),
        ];
        for &(y, x) in &pairs {
            assert!(
                (atan2(y, x) - y.atan2(x)).abs() < 1e-13,
                "atan2({y}, {x}) drift: {} vs {}",
                atan2(y, x),
                y.atan2(x)
            );
            let h = hypot(x, y);
            let s = x.hypot(y);
            if s == 0.0 {
                assert_eq!(h, 0.0);
            } else {
                assert!(
                    ((h - s) / s).abs() < 1e-14,
                    "hypot({x}, {y}) drift: {h} vs {s}"
                );
            }
        }
        assert!(sin(f64::NAN).is_nan());
        assert!(cos(f64::INFINITY).is_nan());
        assert!(atan2(f64::NAN, 1.0).is_nan());
    }

    #[test]
    fn hypot_and_atan2_match_ieee754_special_values() {
        assert!(hypot(f64::NAN, 0.0).is_nan());
        assert!(hypot(0.0, f64::NAN).is_nan());
        assert_eq!(hypot(f64::INFINITY, f64::NAN), f64::INFINITY);
        assert_eq!(hypot(f64::NAN, f64::INFINITY), f64::INFINITY);
        assert_eq!(hypot(f64::NEG_INFINITY, f64::NAN), f64::INFINITY);

        for (y, x) in [
            (f64::INFINITY, f64::INFINITY),
            (f64::INFINITY, f64::NEG_INFINITY),
            (f64::NEG_INFINITY, f64::INFINITY),
            (f64::NEG_INFINITY, f64::NEG_INFINITY),
        ] {
            assert!((atan2(y, x) - y.atan2(x)).abs() < 1e-14);
        }
    }
}
