//! Declarative zero-overlap, point-compatible `(Regular, Bold)` Proportional UI-Sans masters.

pub mod digits;
pub mod lower;
pub mod punct;
pub mod upper;

use super::{MasterGlyph, MonoMetrics, compile_master_upright};
use crate::latin::FontWeight;
use crate::outline::{CAP_HEIGHT, GlyphOutline, OVERSHOOT};

/// Neo-grotesque Proportional UI-Sans metrics (`xh = 1096`, `53.5%` UPM).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SansMetrics {
    pub v: f64,
    pub h: f64,
    pub d: f64,
    pub trap: f64,
    pub cap: f64,
    pub xh: f64,
    pub desc: f64,
    pub ov: f64,
    pub dot_r: f64,
}

impl SansMetrics {
    /// Returns metrics for `FontWeight::Regular` (`t = 0.0`) or `FontWeight::Bold` (`t = 1.0`).
    #[must_use]
    pub const fn for_weight(weight: FontWeight) -> Self {
        match weight {
            FontWeight::Regular => Self::lerp_const(0.0),
            FontWeight::Bold => Self::lerp_const(1.0),
        }
    }

    /// Linearly interpolates UI-Sans metrics between Regular (`0.0`) and Bold (`1.0`).
    #[must_use]
    pub const fn lerp(t: f64) -> Self {
        Self::lerp_const(t)
    }

    const fn lerp_const(t: f64) -> Self {
        let v = 192.0 + (264.0 - 192.0) * t;
        let h = 166.0 + (224.0 - 166.0) * t;
        let d = 178.0 + (244.0 - 178.0) * t;
        let trap = 20.0 + (26.0 - 20.0) * t;
        let dot_r = 102.0 + (130.0 - 102.0) * t;
        Self {
            v,
            h,
            d,
            trap,
            cap: CAP_HEIGHT as f64,
            xh: 1096.0,
            desc: -380.0,
            ov: OVERSHOOT as f64,
            dot_r,
        }
    }

    /// Adapts this metric frame to a specific proportional advance width `adv`.
    #[must_use]
    pub const fn as_frame(self, adv: f64) -> MonoMetrics {
        MonoMetrics {
            v: self.v,
            h: self.h,
            d: self.d,
            trap: self.trap,
            cap: self.cap,
            xh: self.xh,
            desc: self.desc,
            ov: self.ov,
            adv,
            dot_r: self.dot_r,
        }
    }
}

/// Builds the point-compatible Proportional UI-Sans master for any printable ASCII char `0x21..=0x7E`.
#[must_use]
pub fn build_sans_ascii_master(ch: char, weight: FontWeight, cursive: bool) -> MasterGlyph {
    let m = SansMetrics::for_weight(weight);
    match ch {
        'A'..='Z' => upper::build_upper(ch, m),
        'a'..='z' => lower::build_lower(ch, m, cursive),
        '0'..='9' => digits::build_digit(ch, m),
        _ => punct::build_punct(ch, m),
    }
}

/// Compiles one Proportional UI-Sans ASCII glyph upright preserving intentional optical sidebearings.
#[must_use]
pub fn compile_sans_ascii_upright(
    ch: char,
    weight: FontWeight,
    cursive: bool,
) -> (u16, GlyphOutline) {
    let master = build_sans_ascii_master(ch, weight, cursive);
    let adv = master.advance;
    (adv, compile_master_upright(&master))
}
