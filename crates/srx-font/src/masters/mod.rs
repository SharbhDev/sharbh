//! Declarative zero-overlap, point-compatible `(Regular, Bold)` Mono & ligature masters.

pub mod digits;
pub mod geom;
pub mod ligatures;
pub mod lower;
pub mod punct;
pub mod sans;
pub mod upper;

pub use sans::SansMetrics;

use crate::latin::{FontStyle, FontWeight};
use crate::outline::{
    CAP_HEIGHT, GlyphOutline, ITALIC_SLANT_TAN, MONO_ADVANCE, OVERSHOOT, PathCmd, X_HEIGHT,
};

/// Single closed declarative spline contour (`clockwise = true` for outer, `false` for hole).
#[derive(Debug, Clone, PartialEq)]
pub struct MasterContour {
    pub cmds: Vec<PathCmd>,
    pub clockwise: bool,
}

/// Complete declarative master glyph with intentional optical advance width and sidebearings.
#[derive(Debug, Clone, PartialEq)]
pub struct MasterGlyph {
    pub contours: Vec<MasterContour>,
    pub advance: u16,
}

/// Unified Wave 9 Mono design metrics supporting linear interpolation `t in [0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MonoMetrics {
    pub v: f64,
    pub h: f64,
    pub d: f64,
    pub trap: f64,
    pub cap: f64,
    pub xh: f64,
    pub desc: f64,
    pub ov: f64,
    pub adv: f64,
    pub dot_r: f64,
}

impl MonoMetrics {
    /// Returns metrics for `FontWeight::Regular` (`t = 0.0`) or `FontWeight::Bold` (`t = 1.0`).
    #[must_use]
    pub const fn for_weight(weight: FontWeight) -> Self {
        match weight {
            FontWeight::Regular => Self::lerp_const(0.0),
            FontWeight::Bold => Self::lerp_const(1.0),
        }
    }

    /// Linearly interpolates Mono metrics between Regular (`0.0`) and Bold (`1.0`).
    #[must_use]
    pub const fn lerp(t: f64) -> Self {
        Self::lerp_const(t)
    }

    const fn lerp_const(t: f64) -> Self {
        let v = 196.0 + (290.0 - 196.0) * t;
        let h = 168.0 + (248.0 - 168.0) * t;
        let d = 182.0 + (268.0 - 182.0) * t;
        let trap = 22.0 + (32.0 - 22.0) * t;
        let dot_r = 104.0 + (142.0 - 104.0) * t;
        Self {
            v,
            h,
            d,
            trap,
            cap: CAP_HEIGHT as f64,
            xh: X_HEIGHT as f64,
            desc: -380.0,
            ov: OVERSHOOT as f64,
            adv: MONO_ADVANCE as f64,
            dot_r,
        }
    }
}

/// Linearly interpolates two point-compatible master glyphs (`t = 0.0` => `reg`, `t = 1.0` => `bold`).
pub fn interpolate_master(
    reg: &MasterGlyph,
    bold: &MasterGlyph,
    t: f64,
) -> Result<MasterGlyph, String> {
    if reg.contours.len() != bold.contours.len() {
        return Err(format!(
            "contour count mismatch: reg={}, bold={}",
            reg.contours.len(),
            bold.contours.len()
        ));
    }
    let lerp_f = |a: f64, b: f64| a + (b - a) * t;
    let mut contours = Vec::with_capacity(reg.contours.len());
    for (ci, (rc, bc)) in reg.contours.iter().zip(bold.contours.iter()).enumerate() {
        if rc.clockwise != bc.clockwise {
            return Err(format!(
                "contour {ci} winding mismatch: reg={}, bold={}",
                rc.clockwise, bc.clockwise
            ));
        }
        if rc.cmds.len() != bc.cmds.len() {
            return Err(format!(
                "contour {ci} command length mismatch: reg={}, bold={}",
                rc.cmds.len(),
                bc.cmds.len()
            ));
        }
        let mut cmds = Vec::with_capacity(rc.cmds.len());
        for (ki, (&ra, &ba)) in rc.cmds.iter().zip(bc.cmds.iter()).enumerate() {
            let cmd = match (ra, ba) {
                (PathCmd::Move(x0, y0), PathCmd::Move(x1, y1)) => {
                    PathCmd::Move(lerp_f(x0, x1), lerp_f(y0, y1))
                }
                (PathCmd::Line(x0, y0), PathCmd::Line(x1, y1)) => {
                    PathCmd::Line(lerp_f(x0, x1), lerp_f(y0, y1))
                }
                (PathCmd::Quad(cx0, cy0, x0, y0), PathCmd::Quad(cx1, cy1, x1, y1)) => {
                    PathCmd::Quad(
                        lerp_f(cx0, cx1),
                        lerp_f(cy0, cy1),
                        lerp_f(x0, x1),
                        lerp_f(y0, y1),
                    )
                }
                (
                    PathCmd::Cubic(a0, b0, c0, d0, x0, y0),
                    PathCmd::Cubic(a1, b1, c1, d1, x1, y1),
                ) => PathCmd::Cubic(
                    lerp_f(a0, a1),
                    lerp_f(b0, b1),
                    lerp_f(c0, c1),
                    lerp_f(d0, d1),
                    lerp_f(x0, x1),
                    lerp_f(y0, y1),
                ),
                (PathCmd::Close, PathCmd::Close) => PathCmd::Close,
                _ => {
                    return Err(format!(
                        "contour {ci} command {ki} variant mismatch: reg={ra:?}, bold={ba:?}"
                    ));
                }
            };
            cmds.push(cmd);
        }
        contours.push(MasterContour {
            cmds,
            clockwise: rc.clockwise,
        });
    }
    let advance = (f64::from(reg.advance) + (f64::from(bold.advance) - f64::from(reg.advance)) * t)
        .round()
        .clamp(0.0, f64::from(u16::MAX)) as u16;
    Ok(MasterGlyph { contours, advance })
}

/// Compiles a declarative master upright without re-centering (preserves optical sidebearings).
#[must_use]
pub fn compile_master_upright(master: &MasterGlyph) -> GlyphOutline {
    let mut outline = GlyphOutline::empty();
    for contour in &master.contours {
        outline.compile_path(&contour.cmds, contour.clockwise);
    }
    outline
}

/// Compiles a declarative master for `style`, shearing italic glyphs and restoring X-extrema.
#[must_use]
pub fn compile_master(master: &MasterGlyph, style: FontStyle) -> GlyphOutline {
    let mut outline = compile_master_upright(master);
    if style.is_italic() {
        let pivot_y = f64::from(X_HEIGHT) * 0.35;
        outline.shear_italic(ITALIC_SLANT_TAN, pivot_y);
    }
    outline
}

/// Builds the point-compatible declarative Mono master for any printable ASCII char `0x21..=0x7E`.
#[must_use]
pub fn build_mono_ascii_master(ch: char, weight: FontWeight, cursive: bool) -> MasterGlyph {
    let m = MonoMetrics::for_weight(weight);
    match ch {
        'A'..='Z' => upper::build_upper(ch, m),
        'a'..='z' => lower::build_lower(ch, m, cursive),
        '0'..='9' => digits::build_digit(ch, m),
        _ => punct::build_punct(ch, m),
    }
}

/// Compiles one Mono ASCII glyph upright with intentional optical sidebearings inside `[0, 1228]`.
#[must_use]
pub fn compile_mono_ascii_upright(
    ch: char,
    weight: FontWeight,
    cursive: bool,
) -> (u16, GlyphOutline) {
    let master = build_mono_ascii_master(ch, weight, cursive);
    let adv = master.advance;
    (adv, compile_master_upright(&master))
}
