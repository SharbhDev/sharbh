//! Tabular lining figures `'0'..='9'` (`adv = 1140`) for Proportional UI-Sans.

use super::SansMetrics;
use crate::masters::{MasterGlyph, digits};

/// Uniform tabular advance width for UI-Sans digits `'0'..='9'`.
pub const SANS_DIGIT_ADVANCE: u16 = 1140;

/// Builds the point-compatible tabular lining digit master for `'0'..='9'` at `adv = 1140`.
#[must_use]
pub fn build_digit(ch: char, m: SansMetrics) -> MasterGlyph {
    let frame = m.as_frame(f64::from(SANS_DIGIT_ADVANCE));
    let mut g = digits::build_digit(ch, frame);
    // For UI-Sans '1', keep a crisp clean grotesque flag without the wide Mono base serif.
    if ch == '1' {
        let cx = f64::from(SANS_DIGIT_ADVANCE) * 0.5;
        let sx0 = cx - m.v * 0.36;
        let sx1 = sx0 + m.v;
        let cap = m.cap;
        let sf = m.h * 0.94;
        g.contours = vec![crate::masters::geom::poly_contour(
            &[
                (sx0, 0.0),
                (sx0, cap - sf - 140.0),
                (270.0, cap - sf - 220.0),
                (270.0, cap - 168.0),
                (sx0 + 10.0, cap),
                (sx1, cap),
                (sx1, 0.0),
            ],
            true,
        )];
    }
    g
}
