//! Zero-dependency pure-Rust quarter-pixel (`0.25 px`) packed vector bytecode IR.
//!
//! Shared directly via `#[path]` by both `srx-icons` and `srx-font` so the font
//! compiler keeps zero external crates in `crates/srx-font/Cargo.lock`.

use std::fmt::Write as _;

/// Bias added to quarter-pixel signed coordinates so `u8` covers `-4.0..=59.75`.
pub const COORD_BIAS: i16 = 16;

/// End of bytecode stream (optional trailing sentinel).
pub const OP_END: u8 = 0x00;
/// Switch paint mode to solid stroke.
pub const OP_STYLE_STROKE: u8 = 0x01;
/// Switch paint mode to dashed stroke: `[dash_len, gap_len]`.
pub const OP_STYLE_STROKE_DASHED: u8 = 0x02;
/// Switch paint mode to clockwise filled contour.
pub const OP_STYLE_FILL_CW: u8 = 0x03;
/// Switch paint mode to counter-clockwise filled contour.
pub const OP_STYLE_FILL_CCW: u8 = 0x04;

/// Start a new subpath: `[x, y]`.
pub const OP_MOVE_TO: u8 = 0x10;
/// Line segment from current point: `[x, y]`.
pub const OP_LINE_TO: u8 = 0x11;
/// Quadratic Bezier segment: `[cx, cy, x, y]`.
pub const OP_QUAD_TO: u8 = 0x12;
/// Cubic Bezier segment: `[c1x, c1y, c2x, c2y, x, y]`.
pub const OP_CUBIC_TO: u8 = 0x13;
/// Endpoint SVG elliptical arc (x-axis rotation `0`): `[rx_len, ry_len, flags, x, y]`.
pub const OP_ARC_TO: u8 = 0x14;
/// Close current subpath back to its `MoveTo` origin.
pub const OP_CLOSE: u8 = 0x1F;

/// Circle primitive: `[cx, cy, r_len]`.
pub const OP_CIRCLE: u8 = 0x20;
/// Rounded rectangle primitive: `[x, y, w_len, h_len, rx_len]`.
pub const OP_ROUNDED_RECT: u8 = 0x21;
/// Solid round dot primitive (replaces `h.01` stroke hacks): `[cx, cy]`.
pub const OP_DOT: u8 = 0x22;
/// Axis-aligned ellipse primitive: `[cx, cy, rx_len, ry_len]`.
pub const OP_ELLIPSE: u8 = 0x23;

/// Returns `true` when `c` is a Unicode bidirectional override, isolate, or mark control.
#[must_use]
pub const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// `OP_ARC_TO` flag for `large-arc-flag = 1`.
pub const ARC_LARGE: u8 = 0x01;
/// `OP_ARC_TO` flag for `sweep-flag = 1`.
pub const ARC_SWEEP: u8 = 0x02;
/// `OP_ARC_TO` flag for both `large-arc-flag = 1` and `sweep-flag = 1`.
pub const ARC_LARGE_SWEEP: u8 = 0x03;

/// Encodes an integer coordinate on the `24x24` grid at `0.25 px` resolution.
#[must_use]
pub const fn q(whole: i16) -> u8 {
    let raw = whole * 4 + COORD_BIAS;
    if raw < 0 {
        0
    } else if raw > 255 {
        255
    } else {
        raw as u8
    }
}

/// Encodes `whole + quarters/4.0` on the `24x24` grid at `0.25 px` resolution.
///
/// For negative coordinates pass explicit signed quarters (for example `q4(-1, -2)` = `-1.5`).
#[must_use]
pub const fn q4(whole: i16, quarters: i16) -> u8 {
    let raw = whole * 4 + quarters + COORD_BIAS;
    if raw < 0 {
        0
    } else if raw > 255 {
        255
    } else {
        raw as u8
    }
}

/// Encodes a non-negative length or radius (`0.0..=63.75`) at `0.25 px` resolution.
#[must_use]
pub const fn ql(whole: u16, quarters: u16) -> u8 {
    let raw = whole * 4 + quarters;
    if raw > 255 { 255 } else { raw as u8 }
}

/// Decodes a biased quarter-pixel coordinate byte into `f32` viewBox units.
#[must_use]
pub fn decode_coord(v: u8) -> f32 {
    (f32::from(v) - f32::from(COORD_BIAS)) * 0.25
}

/// Decodes an unsigned quarter-pixel length or radius byte into `f32` viewBox units.
#[must_use]
pub fn decode_len(v: u8) -> f32 {
    f32::from(v) * 0.25
}

/// Optical sizing tier defining output pixel size and compensating viewBox stroke width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OpticalSize {
    /// `16x16` dense UI chrome (`1.25 px` on screen).
    Size16,
    /// `20x20` toolbar controls (`1.375 px` on screen).
    Size20,
    /// `24x24` canonical baseline (`1.50 px` on screen).
    #[default]
    Size24,
    /// `48x48` living-room TV / hero cards (`2.50 dp` on screen).
    Size48Tv,
}

impl OpticalSize {
    /// All four optical tiers in ascending size order.
    pub const ALL: [Self; 4] = [Self::Size16, Self::Size20, Self::Size24, Self::Size48Tv];

    /// Rendered square edge size in pixels (or `dp` for TV).
    #[must_use]
    pub const fn px(self) -> u16 {
        match self {
            Self::Size16 => 16,
            Self::Size20 => 20,
            Self::Size24 => 24,
            Self::Size48Tv => 48,
        }
    }

    /// Compensating `stroke-width` in `24x24` viewBox coordinates.
    #[must_use]
    pub const fn viewbox_stroke_width(self) -> f32 {
        match self {
            Self::Size16 => 1.875,
            Self::Size20 => 1.65,
            Self::Size24 => 1.5,
            Self::Size48Tv => 1.25,
        }
    }

    /// Short human label for previews and CLI output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Size16 => "16px",
            Self::Size20 => "20px",
            Self::Size24 => "24px",
            Self::Size48Tv => "48px TV",
        }
    }
}

/// Icon visual presentation style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IconStyle {
    /// Standard monochrome line-art stroke.
    #[default]
    Outline,
    /// Active/selected variant adding a subtle `currentColor` tint inside closed shapes.
    Filled,
}

/// Active paint mode inside a vector bytecode stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaintMode {
    Stroke,
    StrokeDashed { dash_q: u8, gap_q: u8 },
    FillCw,
    FillCcw,
}

/// Decoded vector instruction from a packed `&[u8]` stream.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VectorCmd {
    StyleStroke,
    StyleStrokeDashed {
        dash_q: u8,
        gap_q: u8,
    },
    StyleFillCw,
    StyleFillCcw,
    MoveTo {
        x: f32,
        y: f32,
    },
    LineTo {
        x: f32,
        y: f32,
    },
    QuadTo {
        cx: f32,
        cy: f32,
        x: f32,
        y: f32,
    },
    CubicTo {
        c1x: f32,
        c1y: f32,
        c2x: f32,
        c2y: f32,
        x: f32,
        y: f32,
    },
    ArcTo {
        rx: f32,
        ry: f32,
        large_arc: bool,
        sweep: bool,
        x: f32,
        y: f32,
    },
    Close,
    Circle {
        cx: f32,
        cy: f32,
        r: f32,
    },
    RoundedRect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        rx: f32,
    },
    Dot {
        cx: f32,
        cy: f32,
    },
    Ellipse {
        cx: f32,
        cy: f32,
        rx: f32,
        ry: f32,
    },
}

/// Validation or decoding error returned for malformed vector bytecode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IrError {
    UnknownOpcode(u8),
    Truncated { op: u8 },
    EmptyIcon,
    OutOfBounds { coord: f32 },
    InvalidRadius,
    InvalidArcFlags(u8),
    PathCommandWithoutMove,
}

impl std::fmt::Display for IrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::UnknownOpcode(op) => write!(f, "unknown vector IR opcode 0x{op:02X}"),
            Self::Truncated { op } => {
                write!(f, "truncated vector IR payload for opcode 0x{op:02X}")
            }
            Self::EmptyIcon => write!(f, "vector IR stream contains no drawable primitives"),
            Self::OutOfBounds { coord } => write!(f, "vector IR coordinate {coord} out of bounds"),
            Self::InvalidRadius => write!(f, "vector IR radius, width, or height must be positive"),
            Self::InvalidArcFlags(fl) => write!(f, "invalid vector IR arc flags 0x{fl:02X}"),
            Self::PathCommandWithoutMove => {
                write!(f, "vector IR path command appears before MoveTo")
            }
        }
    }
}

impl std::error::Error for IrError {}

/// Zero-allocation iterator decoding packed vector bytecode instructions.
#[derive(Debug, Clone)]
pub struct VectorIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> VectorIter<'a> {
    /// Creates an iterator starting at byte `0`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            done: false,
        }
    }

    fn take(&mut self, op: u8) -> Result<u8, IrError> {
        let Some(&b) = self.bytes.get(self.pos) else {
            self.done = true;
            return Err(IrError::Truncated { op });
        };
        self.pos += 1;
        Ok(b)
    }
}

impl Iterator for VectorIter<'_> {
    type Item = Result<VectorCmd, IrError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let &op = self.bytes.get(self.pos)?;
        self.pos += 1;
        let cmd = match op {
            OP_END => {
                self.done = true;
                return None;
            }
            OP_STYLE_STROKE => Ok(VectorCmd::StyleStroke),
            OP_STYLE_STROKE_DASHED => match (self.take(op), self.take(op)) {
                (Ok(dash_q), Ok(gap_q)) => Ok(VectorCmd::StyleStrokeDashed { dash_q, gap_q }),
                (Err(e), _) | (_, Err(e)) => Err(e),
            },
            OP_STYLE_FILL_CW => Ok(VectorCmd::StyleFillCw),
            OP_STYLE_FILL_CCW => Ok(VectorCmd::StyleFillCcw),
            OP_MOVE_TO => match (self.take(op), self.take(op)) {
                (Ok(x), Ok(y)) => Ok(VectorCmd::MoveTo {
                    x: decode_coord(x),
                    y: decode_coord(y),
                }),
                (Err(e), _) | (_, Err(e)) => Err(e),
            },
            OP_LINE_TO => match (self.take(op), self.take(op)) {
                (Ok(x), Ok(y)) => Ok(VectorCmd::LineTo {
                    x: decode_coord(x),
                    y: decode_coord(y),
                }),
                (Err(e), _) | (_, Err(e)) => Err(e),
            },
            OP_QUAD_TO => {
                let (a, b, c, d) = (self.take(op), self.take(op), self.take(op), self.take(op));
                match (a, b, c, d) {
                    (Ok(cx), Ok(cy), Ok(x), Ok(y)) => Ok(VectorCmd::QuadTo {
                        cx: decode_coord(cx),
                        cy: decode_coord(cy),
                        x: decode_coord(x),
                        y: decode_coord(y),
                    }),
                    (Err(e), _, _, _)
                    | (_, Err(e), _, _)
                    | (_, _, Err(e), _)
                    | (_, _, _, Err(e)) => Err(e),
                }
            }
            OP_CUBIC_TO => {
                let res = (
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                );
                match res {
                    (Ok(c1x), Ok(c1y), Ok(c2x), Ok(c2y), Ok(x), Ok(y)) => Ok(VectorCmd::CubicTo {
                        c1x: decode_coord(c1x),
                        c1y: decode_coord(c1y),
                        c2x: decode_coord(c2x),
                        c2y: decode_coord(c2y),
                        x: decode_coord(x),
                        y: decode_coord(y),
                    }),
                    (Err(e), _, _, _, _, _)
                    | (_, Err(e), _, _, _, _)
                    | (_, _, Err(e), _, _, _)
                    | (_, _, _, Err(e), _, _)
                    | (_, _, _, _, Err(e), _)
                    | (_, _, _, _, _, Err(e)) => Err(e),
                }
            }
            OP_ARC_TO => {
                let res = (
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                );
                match res {
                    (Ok(rx), Ok(ry), Ok(flags), Ok(x), Ok(y)) => {
                        if (flags & !ARC_LARGE_SWEEP) != 0 {
                            self.done = true;
                            Err(IrError::InvalidArcFlags(flags))
                        } else {
                            Ok(VectorCmd::ArcTo {
                                rx: decode_len(rx),
                                ry: decode_len(ry),
                                large_arc: (flags & ARC_LARGE) != 0,
                                sweep: (flags & ARC_SWEEP) != 0,
                                x: decode_coord(x),
                                y: decode_coord(y),
                            })
                        }
                    }
                    (Err(e), _, _, _, _)
                    | (_, Err(e), _, _, _)
                    | (_, _, Err(e), _, _)
                    | (_, _, _, Err(e), _)
                    | (_, _, _, _, Err(e)) => Err(e),
                }
            }
            OP_CLOSE => Ok(VectorCmd::Close),
            OP_CIRCLE => match (self.take(op), self.take(op), self.take(op)) {
                (Ok(cx), Ok(cy), Ok(r)) => Ok(VectorCmd::Circle {
                    cx: decode_coord(cx),
                    cy: decode_coord(cy),
                    r: decode_len(r),
                }),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
            },
            OP_ROUNDED_RECT => {
                let res = (
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                    self.take(op),
                );
                match res {
                    (Ok(x), Ok(y), Ok(w), Ok(h), Ok(rx)) => Ok(VectorCmd::RoundedRect {
                        x: decode_coord(x),
                        y: decode_coord(y),
                        w: decode_len(w),
                        h: decode_len(h),
                        rx: decode_len(rx),
                    }),
                    (Err(e), _, _, _, _)
                    | (_, Err(e), _, _, _)
                    | (_, _, Err(e), _, _)
                    | (_, _, _, Err(e), _)
                    | (_, _, _, _, Err(e)) => Err(e),
                }
            }
            OP_DOT => match (self.take(op), self.take(op)) {
                (Ok(cx), Ok(cy)) => Ok(VectorCmd::Dot {
                    cx: decode_coord(cx),
                    cy: decode_coord(cy),
                }),
                (Err(e), _) | (_, Err(e)) => Err(e),
            },
            OP_ELLIPSE => {
                let res = (self.take(op), self.take(op), self.take(op), self.take(op));
                match res {
                    (Ok(cx), Ok(cy), Ok(rx), Ok(ry)) => Ok(VectorCmd::Ellipse {
                        cx: decode_coord(cx),
                        cy: decode_coord(cy),
                        rx: decode_len(rx),
                        ry: decode_len(ry),
                    }),
                    (Err(e), _, _, _)
                    | (_, Err(e), _, _)
                    | (_, _, Err(e), _)
                    | (_, _, _, Err(e)) => Err(e),
                }
            }
            other => {
                self.done = true;
                Err(IrError::UnknownOpcode(other))
            }
        };
        Some(cmd)
    }
}

fn check_endpoint(v: f32) -> Result<(), IrError> {
    if !v.is_finite() || !(0.0..=24.0).contains(&v) {
        return Err(IrError::OutOfBounds { coord: v });
    }
    Ok(())
}

fn check_ctrl(v: f32) -> Result<(), IrError> {
    if !v.is_finite() || !(-4.0..=28.0).contains(&v) {
        return Err(IrError::OutOfBounds { coord: v });
    }
    Ok(())
}

/// Validates a packed vector bytecode stream and returns its decoded command count.
pub fn validate_bytecode(bytecode: &[u8]) -> Result<usize, IrError> {
    let mut count = 0usize;
    let mut drawables = 0usize;
    let mut has_move = false;

    for item in VectorIter::new(bytecode) {
        let cmd = item?;
        count += 1;
        match cmd {
            VectorCmd::StyleStroke | VectorCmd::StyleFillCw | VectorCmd::StyleFillCcw => {
                has_move = false;
            }
            VectorCmd::StyleStrokeDashed { dash_q, gap_q } => {
                if dash_q == 0 || gap_q == 0 {
                    return Err(IrError::InvalidRadius);
                }
                has_move = false;
            }
            VectorCmd::MoveTo { x, y } => {
                check_endpoint(x)?;
                check_endpoint(y)?;
                has_move = true;
            }
            VectorCmd::LineTo { x, y } => {
                if !has_move {
                    return Err(IrError::PathCommandWithoutMove);
                }
                check_endpoint(x)?;
                check_endpoint(y)?;
                drawables += 1;
            }
            VectorCmd::QuadTo { cx, cy, x, y } => {
                if !has_move {
                    return Err(IrError::PathCommandWithoutMove);
                }
                check_ctrl(cx)?;
                check_ctrl(cy)?;
                check_endpoint(x)?;
                check_endpoint(y)?;
                drawables += 1;
            }
            VectorCmd::CubicTo {
                c1x,
                c1y,
                c2x,
                c2y,
                x,
                y,
            } => {
                if !has_move {
                    return Err(IrError::PathCommandWithoutMove);
                }
                check_ctrl(c1x)?;
                check_ctrl(c1y)?;
                check_ctrl(c2x)?;
                check_ctrl(c2y)?;
                check_endpoint(x)?;
                check_endpoint(y)?;
                drawables += 1;
            }
            VectorCmd::ArcTo { rx, ry, x, y, .. } => {
                if !has_move {
                    return Err(IrError::PathCommandWithoutMove);
                }
                if !rx.is_finite() || !ry.is_finite() || rx <= 0.0 || ry <= 0.0 {
                    return Err(IrError::InvalidRadius);
                }
                check_endpoint(x)?;
                check_endpoint(y)?;
                drawables += 1;
            }
            VectorCmd::Close => {
                if !has_move {
                    return Err(IrError::PathCommandWithoutMove);
                }
            }
            VectorCmd::Circle { cx, cy, r } => {
                check_endpoint(cx)?;
                check_endpoint(cy)?;
                if !r.is_finite() || r <= 0.0 {
                    return Err(IrError::InvalidRadius);
                }
                has_move = false;
                drawables += 1;
            }
            VectorCmd::RoundedRect { x, y, w, h, rx } => {
                check_endpoint(x)?;
                check_endpoint(y)?;
                check_endpoint(x + w)?;
                check_endpoint(y + h)?;
                if !w.is_finite() || !h.is_finite() || !rx.is_finite() || w <= 0.0 || h <= 0.0 {
                    return Err(IrError::InvalidRadius);
                }
                has_move = false;
                drawables += 1;
            }
            VectorCmd::Dot { cx, cy } => {
                check_endpoint(cx)?;
                check_endpoint(cy)?;
                has_move = false;
                drawables += 1;
            }
            VectorCmd::Ellipse { cx, cy, rx, ry } => {
                check_endpoint(cx)?;
                check_endpoint(cy)?;
                if !rx.is_finite() || !ry.is_finite() || rx <= 0.0 || ry <= 0.0 {
                    return Err(IrError::InvalidRadius);
                }
                has_move = false;
                drawables += 1;
            }
        }
    }

    if drawables == 0 {
        return Err(IrError::EmptyIcon);
    }
    Ok(count)
}

fn fmt_num(out: &mut String, v: f32) {
    let scaled = (v * 1000.0).round();
    if scaled == 0.0 {
        out.push('0');
        return;
    }
    let abs = scaled.abs();
    let i_part = (abs / 1000.0).floor() as i64;
    let f_part = (abs - (i_part as f32) * 1000.0).round() as i64;
    if scaled < 0.0 {
        out.push('-');
    }
    let _ = write!(out, "{i_part}");
    if f_part != 0 {
        let mut frac = f_part;
        let mut width = 3usize;
        while frac % 10 == 0 && width > 1 {
            frac /= 10;
            width -= 1;
        }
        out.push('.');
        match width {
            3 => {
                let _ = write!(out, "{frac:03}");
            }
            2 => {
                let _ = write!(out, "{frac:02}");
            }
            _ => {
                let _ = write!(out, "{frac}");
            }
        }
    }
}

fn push_paint_attrs(out: &mut String, paint: PaintMode, style: IconStyle, closed: bool) {
    match paint {
        PaintMode::Stroke => {
            if matches!(style, IconStyle::Filled) && closed {
                out.push_str(r#" fill="currentColor" fill-opacity="0.22""#);
            }
        }
        PaintMode::StrokeDashed { dash_q, gap_q } => {
            out.push_str(r#" stroke-dasharray=""#);
            fmt_num(out, decode_len(dash_q));
            out.push(' ');
            fmt_num(out, decode_len(gap_q));
            out.push('"');
            if matches!(style, IconStyle::Filled) && closed {
                out.push_str(r#" fill="currentColor" fill-opacity="0.22""#);
            }
        }
        PaintMode::FillCw => {
            out.push_str(r#" fill="currentColor" stroke="none""#);
        }
        PaintMode::FillCcw => {
            out.push_str(r#" fill="currentColor" fill-rule="evenodd" stroke="none""#);
        }
    }
}

fn flush_path(
    out: &mut String,
    path_buf: &mut String,
    paint: PaintMode,
    style: IconStyle,
    has_close: &mut bool,
) {
    if path_buf.is_empty() {
        return;
    }
    out.push_str(r#"<path d=""#);
    out.push_str(path_buf);
    out.push('"');
    push_paint_attrs(out, paint, style, *has_close);
    out.push_str("/>");
    path_buf.clear();
    *has_close = false;
}

/// Renders only the inner SVG element sequence (`<path>`, `<circle>`, `<rect>`, `<ellipse>`)
/// for packed vector IR bytecode without an outer `<svg>` wrapper.
#[must_use]
pub fn render_svg_inner(bytecode: &[u8], size: OpticalSize, style: IconStyle) -> String {
    let mut out = String::with_capacity(bytecode.len() * 6 + 64);
    let sw = size.viewbox_stroke_width();

    let mut paint = PaintMode::Stroke;
    let mut path_buf = String::new();
    let mut path_closed = false;

    for item in VectorIter::new(bytecode) {
        let Ok(cmd) = item else {
            break;
        };
        match cmd {
            VectorCmd::StyleStroke => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                paint = PaintMode::Stroke;
            }
            VectorCmd::StyleStrokeDashed { dash_q, gap_q } => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                paint = PaintMode::StrokeDashed { dash_q, gap_q };
            }
            VectorCmd::StyleFillCw => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                paint = PaintMode::FillCw;
            }
            VectorCmd::StyleFillCcw => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                paint = PaintMode::FillCcw;
            }
            VectorCmd::MoveTo { x, y } => {
                path_buf.push('M');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::LineTo { x, y } => {
                path_buf.push('L');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::QuadTo { cx, cy, x, y } => {
                path_buf.push('Q');
                fmt_num(&mut path_buf, cx);
                path_buf.push(' ');
                fmt_num(&mut path_buf, cy);
                path_buf.push(' ');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::CubicTo {
                c1x,
                c1y,
                c2x,
                c2y,
                x,
                y,
            } => {
                path_buf.push('C');
                fmt_num(&mut path_buf, c1x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, c1y);
                path_buf.push(' ');
                fmt_num(&mut path_buf, c2x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, c2y);
                path_buf.push(' ');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::ArcTo {
                rx,
                ry,
                large_arc,
                sweep,
                x,
                y,
            } => {
                path_buf.push('A');
                fmt_num(&mut path_buf, rx);
                path_buf.push(' ');
                fmt_num(&mut path_buf, ry);
                path_buf.push_str(" 0 ");
                path_buf.push(if large_arc { '1' } else { '0' });
                path_buf.push(' ');
                path_buf.push(if sweep { '1' } else { '0' });
                path_buf.push(' ');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::Close => {
                path_buf.push('Z');
                path_closed = true;
            }
            VectorCmd::Circle { cx, cy, r } => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                out.push_str(r#"<circle cx=""#);
                fmt_num(&mut out, cx);
                out.push_str(r#"" cy=""#);
                fmt_num(&mut out, cy);
                out.push_str(r#"" r=""#);
                fmt_num(&mut out, r);
                out.push('"');
                push_paint_attrs(&mut out, paint, style, true);
                out.push_str("/>");
            }
            VectorCmd::RoundedRect { x, y, w, h, rx } => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                out.push_str(r#"<rect x=""#);
                fmt_num(&mut out, x);
                out.push_str(r#"" y=""#);
                fmt_num(&mut out, y);
                out.push_str(r#"" width=""#);
                fmt_num(&mut out, w);
                out.push_str(r#"" height=""#);
                fmt_num(&mut out, h);
                out.push('"');
                if rx > 0.0 {
                    out.push_str(r#" rx=""#);
                    fmt_num(&mut out, rx);
                    out.push('"');
                }
                push_paint_attrs(&mut out, paint, style, true);
                out.push_str("/>");
            }
            VectorCmd::Dot { cx, cy } => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                out.push_str(r#"<circle cx=""#);
                fmt_num(&mut out, cx);
                out.push_str(r#"" cy=""#);
                fmt_num(&mut out, cy);
                out.push_str(r#"" r=""#);
                fmt_num(&mut out, sw * 0.5);
                out.push_str(r#"" fill="currentColor" stroke="none"/>"#);
            }
            VectorCmd::Ellipse { cx, cy, rx, ry } => {
                flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
                out.push_str(r#"<ellipse cx=""#);
                fmt_num(&mut out, cx);
                out.push_str(r#"" cy=""#);
                fmt_num(&mut out, cy);
                out.push_str(r#"" rx=""#);
                fmt_num(&mut out, rx);
                out.push_str(r#"" ry=""#);
                fmt_num(&mut out, ry);
                out.push('"');
                push_paint_attrs(&mut out, paint, style, true);
                out.push_str("/>");
            }
        }
    }

    flush_path(&mut out, &mut path_buf, paint, style, &mut path_closed);
    out
}

/// Renders packed vector IR bytecode into a deterministic, self-contained SVG string.
#[must_use]
pub fn render_svg(bytecode: &[u8], size: OpticalSize, style: IconStyle) -> String {
    let inner = render_svg_inner(bytecode, size, style);
    let mut out = String::with_capacity(inner.len() + 180);
    let px = size.px();
    let sw = size.viewbox_stroke_width();
    let _ = write!(
        out,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{px}" height="{px}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width=""#
    );
    fmt_num(&mut out, sw);
    out.push_str(r#"" stroke-linecap="round" stroke-linejoin="round">"#);
    out.push_str(&inner);
    out.push_str("</svg>");
    out
}

fn sanitize_symbol_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Renders one `<symbol>` entry for an SVG sprite sheet with sanitized ID.
#[must_use]
pub fn render_svg_symbol(
    symbol_id: &str,
    bytecode: &[u8],
    size: OpticalSize,
    style: IconStyle,
) -> String {
    let safe_id = sanitize_symbol_id(symbol_id);
    let inner = render_svg_inner(bytecode, size, style);
    let sw = size.viewbox_stroke_width();
    let mut out = String::with_capacity(inner.len() + safe_id.len() + 140);
    out.push_str(r#"<symbol id=""#);
    out.push_str(&safe_id);
    out.push_str(r#"" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width=""#);
    fmt_num(&mut out, sw);
    out.push_str(r#"" stroke-linecap="round" stroke-linejoin="round">"#);
    out.push_str(&inner);
    out.push_str("</symbol>");
    out
}

/// Renders a zero-JS, zero-inline-style `<svg><defs><symbol .../></defs></svg>` sprite sheet.
#[must_use]
pub fn render_svg_sprite(entries: &[(&str, &[u8])], size: OpticalSize, style: IconStyle) -> String {
    let mut out = String::with_capacity(entries.len() * 240 + 128);
    out.push_str(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" aria-hidden="true" class="srx-icon-sprite"><defs>"#,
    );
    for &(symbol_id, bytecode) in entries {
        out.push_str(&render_svg_symbol(symbol_id, bytecode, size, style));
    }
    out.push_str("</defs></svg>");
    out
}

/// Flattened stroke contour emitted by [`tessellate_icon`] in output pixel coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct TessellatedStroke {
    pub points: Vec<(f32, f32)>,
    pub closed: bool,
    pub dashed: Option<(f32, f32)>,
}

/// Flattened filled contour emitted by [`tessellate_icon`] in output pixel coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct TessellatedFill {
    pub points: Vec<(f32, f32)>,
    pub clockwise: bool,
    /// `true` when produced by `IconStyle::Filled` soft tint (`0.22` alpha).
    pub translucent: bool,
}

/// Pre-tessellated geometry ready for GPU/GPUI `PathBuilder` caching.
#[derive(Debug, Clone, PartialEq)]
pub struct TessellatedIcon {
    pub strokes: Vec<TessellatedStroke>,
    pub fills: Vec<TessellatedFill>,
    pub stroke_width_px: f32,
    pub size_px: f32,
}

/// Tessellates packed vector IR bytecode into flat pixel-space stroke and fill contours.
#[must_use]
pub fn tessellate_icon(bytecode: &[u8], size: OpticalSize, style: IconStyle) -> TessellatedIcon {
    let size_px = f32::from(size.px());
    let scale = f64::from(size_px) / 24.0;
    let stroke_width_px = (size.viewbox_stroke_width() as f64 * scale) as f32;
    let mut strokes = Vec::new();
    let mut fills = Vec::new();

    let mut paint = PaintMode::Stroke;
    let mut cur: Vec<(f64, f64)> = Vec::new();
    let mut cx = 0.0_f64;
    let mut cy = 0.0_f64;
    let mut sx = 0.0_f64;
    let mut sy = 0.0_f64;

    let flush = |pts: &mut Vec<(f64, f64)>,
                 closed: bool,
                 paint_mode: PaintMode,
                 out_strokes: &mut Vec<TessellatedStroke>,
                 out_fills: &mut Vec<TessellatedFill>| {
        if pts.is_empty() {
            return;
        }
        let scaled: Vec<(f32, f32)> = pts
            .iter()
            .map(|&(x, y)| ((x * scale) as f32, (y * scale) as f32))
            .collect();
        match paint_mode {
            PaintMode::Stroke | PaintMode::StrokeDashed { .. } => {
                if matches!(style, IconStyle::Filled) && closed && scaled.len() >= 3 {
                    out_fills.push(TessellatedFill {
                        points: scaled.clone(),
                        clockwise: true,
                        translucent: true,
                    });
                }
                if scaled.len() >= 2 {
                    let dashed = match paint_mode {
                        PaintMode::StrokeDashed { dash_q, gap_q } => Some((
                            (f64::from(decode_len(dash_q)) * scale) as f32,
                            (f64::from(decode_len(gap_q)) * scale) as f32,
                        )),
                        _ => None,
                    };
                    out_strokes.push(TessellatedStroke {
                        points: scaled,
                        closed,
                        dashed,
                    });
                }
            }
            PaintMode::FillCw | PaintMode::FillCcw => {
                if scaled.len() >= 3 {
                    out_fills.push(TessellatedFill {
                        points: scaled,
                        clockwise: matches!(paint_mode, PaintMode::FillCw),
                        translucent: false,
                    });
                }
            }
        }
        pts.clear();
    };

    let emit_closed_shape = |pts: Vec<(f64, f64)>,
                             paint_mode: PaintMode,
                             out_strokes: &mut Vec<TessellatedStroke>,
                             out_fills: &mut Vec<TessellatedFill>| {
        let mut buf = pts;
        flush(&mut buf, true, paint_mode, out_strokes, out_fills);
    };

    for item in VectorIter::new(bytecode) {
        let Ok(cmd) = item else {
            break;
        };
        match cmd {
            VectorCmd::StyleStroke => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                paint = PaintMode::Stroke;
            }
            VectorCmd::StyleStrokeDashed { dash_q, gap_q } => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                paint = PaintMode::StrokeDashed { dash_q, gap_q };
            }
            VectorCmd::StyleFillCw => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                paint = PaintMode::FillCw;
            }
            VectorCmd::StyleFillCcw => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                paint = PaintMode::FillCcw;
            }
            VectorCmd::MoveTo { x, y } => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                cx = f64::from(x);
                cy = f64::from(y);
                sx = cx;
                sy = cy;
                cur.push((cx, cy));
            }
            VectorCmd::LineTo { x, y } => {
                cx = f64::from(x);
                cy = f64::from(y);
                cur.push((cx, cy));
            }
            VectorCmd::QuadTo {
                cx: qcx,
                cy: qcy,
                x,
                y,
            } => {
                let (ax2, ay2) = (f64::from(x), f64::from(y));
                let (ax1, ay1) = (f64::from(qcx), f64::from(qcy));
                for s in 1..=8usize {
                    let t = (s as f64) / 8.0;
                    let mt = 1.0 - t;
                    cur.push((
                        mt * mt * cx + 2.0 * mt * t * ax1 + t * t * ax2,
                        mt * mt * cy + 2.0 * mt * t * ay1 + t * t * ay2,
                    ));
                }
                cx = ax2;
                cy = ay2;
            }
            VectorCmd::CubicTo {
                c1x,
                c1y,
                c2x,
                c2y,
                x,
                y,
            } => {
                let (ax1, ay1) = (f64::from(c1x), f64::from(c1y));
                let (ax2, ay2) = (f64::from(c2x), f64::from(c2y));
                let (ax3, ay3) = (f64::from(x), f64::from(y));
                for s in 1..=10usize {
                    let t = (s as f64) / 10.0;
                    let mt = 1.0 - t;
                    let x_p = mt * mt * mt * cx
                        + 3.0 * mt * mt * t * ax1
                        + 3.0 * mt * t * t * ax2
                        + t * t * t * ax3;
                    let y_p = mt * mt * mt * cy
                        + 3.0 * mt * mt * t * ay1
                        + 3.0 * mt * t * t * ay2
                        + t * t * t * ay3;
                    cur.push((x_p, y_p));
                }
                cx = ax3;
                cy = ay3;
            }
            VectorCmd::ArcTo {
                rx,
                ry,
                large_arc,
                sweep,
                x,
                y,
            } => {
                let (ax, ay) = (f64::from(x), f64::from(y));
                tess_sample_arc(
                    cx,
                    cy,
                    f64::from(rx).abs(),
                    f64::from(ry).abs(),
                    large_arc,
                    sweep,
                    ax,
                    ay,
                    &mut cur,
                );
                cx = ax;
                cy = ay;
            }
            VectorCmd::Close => {
                flush(&mut cur, true, paint, &mut strokes, &mut fills);
                cx = sx;
                cy = sy;
            }
            VectorCmd::Circle {
                cx: ccx,
                cy: ccy,
                r,
            } => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                let pts = tess_sample_ellipse(
                    f64::from(ccx),
                    f64::from(ccy),
                    f64::from(r),
                    f64::from(r),
                    24,
                );
                emit_closed_shape(pts, paint, &mut strokes, &mut fills);
            }
            VectorCmd::Ellipse {
                cx: ecx,
                cy: ecy,
                rx,
                ry,
            } => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                let pts = tess_sample_ellipse(
                    f64::from(ecx),
                    f64::from(ecy),
                    f64::from(rx),
                    f64::from(ry),
                    24,
                );
                emit_closed_shape(pts, paint, &mut strokes, &mut fills);
            }
            VectorCmd::RoundedRect { x, y, w, h, rx } => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                let (xf, yf, wf, hf) = (f64::from(x), f64::from(y), f64::from(w), f64::from(h));
                let rc = f64::from(rx).min(wf * 0.5).min(hf * 0.5).max(0.0);
                let pts = if rc > 0.0 {
                    tess_sample_rounded_rect(xf, yf, wf, hf, rc)
                } else {
                    vec![(xf, yf), (xf + wf, yf), (xf + wf, yf + hf), (xf, yf + hf)]
                };
                emit_closed_shape(pts, paint, &mut strokes, &mut fills);
            }
            VectorCmd::Dot { cx: dcx, cy: dcy } => {
                flush(&mut cur, false, paint, &mut strokes, &mut fills);
                let r_vb = f64::from(size.viewbox_stroke_width()) * 0.5;
                let pts = tess_sample_ellipse(f64::from(dcx), f64::from(dcy), r_vb, r_vb, 12);
                let scaled = pts
                    .into_iter()
                    .map(|(x, y)| ((x * scale) as f32, (y * scale) as f32))
                    .collect();
                fills.push(TessellatedFill {
                    points: scaled,
                    clockwise: true,
                    translucent: false,
                });
            }
        }
    }

    flush(&mut cur, false, paint, &mut strokes, &mut fills);
    TessellatedIcon {
        strokes,
        fills,
        stroke_width_px,
        size_px,
    }
}

fn tess_sample_ellipse(cx: f64, cy: f64, rx: f64, ry: f64, segs: usize) -> Vec<(f64, f64)> {
    let mut pts = Vec::with_capacity(segs);
    for i in 0..segs {
        let a = core::f64::consts::TAU * (i as f64) / (segs as f64);
        pts.push((cx + rx * a.cos(), cy + ry * a.sin()));
    }
    pts
}

fn tess_sample_rounded_rect(x: f64, y: f64, w: f64, h: f64, r: f64) -> Vec<(f64, f64)> {
    let mut pts = Vec::with_capacity(20);
    let frac = core::f64::consts::FRAC_PI_2;
    let corners = [
        (x + w - r, y + r, -frac, 0.0),
        (x + w - r, y + h - r, 0.0, frac),
        (x + r, y + h - r, frac, core::f64::consts::PI),
        (
            x + r,
            y + r,
            core::f64::consts::PI,
            core::f64::consts::PI + frac,
        ),
    ];
    for (ccx, ccy, a0, a1) in corners {
        for s in 0..=4usize {
            let a = a0 + (a1 - a0) * (s as f64) / 4.0;
            pts.push((ccx + r * a.cos(), ccy + r * a.sin()));
        }
    }
    pts
}

#[allow(clippy::too_many_arguments)]
fn tess_sample_arc(
    x1: f64,
    y1: f64,
    mut rx: f64,
    mut ry: f64,
    large_arc: bool,
    sweep: bool,
    x2: f64,
    y2: f64,
    out: &mut Vec<(f64, f64)>,
) {
    if (x2 - x1).abs() < 1e-6 && (y2 - y1).abs() < 1e-6 {
        return;
    }
    if rx < 1e-6 || ry < 1e-6 {
        out.push((x2, y2));
        return;
    }
    let dx2 = (x1 - x2) * 0.5;
    let dy2 = (y1 - y2) * 0.5;
    let lambda = (dx2 * dx2) / (rx * rx) + (dy2 * dy2) / (ry * ry);
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
    }
    let rx2 = rx * rx;
    let ry2 = ry * ry;
    let x1p2 = dx2 * dx2;
    let y1p2 = dy2 * dy2;
    let num = (rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2).max(0.0);
    let den = (rx2 * y1p2 + ry2 * x1p2).max(1e-9);
    let sign = if large_arc == sweep { -1.0 } else { 1.0 };
    let coef = sign * (num / den).sqrt();
    let cxp = coef * (rx * dy2 / ry);
    let cyp = coef * (-ry * dx2 / rx);
    let cx = cxp + (x1 + x2) * 0.5;
    let cy = cyp + (y1 + y2) * 0.5;
    let angle = |ux: f64, uy: f64, vx: f64, vy: f64| -> f64 {
        let dot = ux * vx + uy * vy;
        let det = ux * vy - uy * vx;
        det.atan2(dot)
    };
    let vx1 = (dx2 - cxp) / rx;
    let vy1 = (dy2 - cyp) / ry;
    let vx2 = (-dx2 - cxp) / rx;
    let vy2 = (-dy2 - cyp) / ry;
    let theta1 = angle(1.0, 0.0, vx1, vy1);
    let mut dtheta = angle(vx1, vy1, vx2, vy2);
    if !sweep && dtheta > 0.0 {
        dtheta -= core::f64::consts::TAU;
    } else if sweep && dtheta < 0.0 {
        dtheta += core::f64::consts::TAU;
    }
    let steps = ((dtheta.abs() / (core::f64::consts::PI / 12.0)).ceil() as usize).clamp(4, 24);
    for s in 1..=steps {
        let t = (s as f64) / (steps as f64);
        let a = theta1 + dtheta * t;
        out.push((cx + rx * a.cos(), cy + ry * a.sin()));
    }
}

fn push_vd_path(
    out: &mut String,
    path_data: &mut String,
    paint: PaintMode,
    style: IconStyle,
    closed: &mut bool,
    sw: f32,
) {
    if path_data.is_empty() {
        return;
    }
    out.push_str(r#"<path android:pathData=""#);
    out.push_str(path_data);
    out.push('"');
    match paint {
        PaintMode::Stroke | PaintMode::StrokeDashed { .. } => {
            if matches!(style, IconStyle::Filled) && *closed {
                out.push_str(r##" android:fillColor="#38FFFFFF""##);
            }
            out.push_str(r##" android:strokeColor="#FFFFFFFF" android:strokeWidth=""##);
            fmt_num(out, sw);
            out.push_str(r#"" android:strokeLineCap="round" android:strokeLineJoin="round"/>"#);
        }
        PaintMode::FillCw | PaintMode::FillCcw => {
            out.push_str(r##" android:fillColor="#FFFFFFFF"/>"##);
        }
    }
    path_data.clear();
    *closed = false;
}

fn push_vd_ellipse(d: &mut String, cx: f32, cy: f32, rx: f32, ry: f32) {
    d.push('M');
    fmt_num(d, cx - rx);
    d.push(' ');
    fmt_num(d, cy);
    d.push('A');
    fmt_num(d, rx);
    d.push(' ');
    fmt_num(d, ry);
    d.push_str(" 0 1 0 ");
    fmt_num(d, cx + rx);
    d.push(' ');
    fmt_num(d, cy);
    d.push('A');
    fmt_num(d, rx);
    d.push(' ');
    fmt_num(d, ry);
    d.push_str(" 0 1 0 ");
    fmt_num(d, cx - rx);
    d.push(' ');
    fmt_num(d, cy);
    d.push('Z');
}

fn push_vd_rounded_rect(d: &mut String, x: f32, y: f32, w: f32, h: f32, rx: f32) {
    let r = rx.min(w * 0.5).min(h * 0.5).max(0.0);
    if r <= 0.0 {
        d.push('M');
        fmt_num(d, x);
        d.push(' ');
        fmt_num(d, y);
        d.push('L');
        fmt_num(d, x + w);
        d.push(' ');
        fmt_num(d, y);
        d.push('L');
        fmt_num(d, x + w);
        d.push(' ');
        fmt_num(d, y + h);
        d.push('L');
        fmt_num(d, x);
        d.push(' ');
        fmt_num(d, y + h);
        d.push('Z');
        return;
    }
    d.push('M');
    fmt_num(d, x + r);
    d.push(' ');
    fmt_num(d, y);
    d.push('L');
    fmt_num(d, x + w - r);
    d.push(' ');
    fmt_num(d, y);
    d.push('A');
    fmt_num(d, r);
    d.push(' ');
    fmt_num(d, r);
    d.push_str(" 0 0 1 ");
    fmt_num(d, x + w);
    d.push(' ');
    fmt_num(d, y + r);
    d.push('L');
    fmt_num(d, x + w);
    d.push(' ');
    fmt_num(d, y + h - r);
    d.push('A');
    fmt_num(d, r);
    d.push(' ');
    fmt_num(d, r);
    d.push_str(" 0 0 1 ");
    fmt_num(d, x + w - r);
    d.push(' ');
    fmt_num(d, y + h);
    d.push('L');
    fmt_num(d, x + r);
    d.push(' ');
    fmt_num(d, y + h);
    d.push('A');
    fmt_num(d, r);
    d.push(' ');
    fmt_num(d, r);
    d.push_str(" 0 0 1 ");
    fmt_num(d, x);
    d.push(' ');
    fmt_num(d, y + h - r);
    d.push('L');
    fmt_num(d, x);
    d.push(' ');
    fmt_num(d, y + r);
    d.push('A');
    fmt_num(d, r);
    d.push(' ');
    fmt_num(d, r);
    d.push_str(" 0 0 1 ");
    fmt_num(d, x + r);
    d.push(' ');
    fmt_num(d, y);
    d.push('Z');
}

/// Renders packed vector IR bytecode as an Android VectorDrawable XML resource for build-time mobile export.
#[must_use]
pub fn render_android_vector_drawable(
    bytecode: &[u8],
    size: OpticalSize,
    style: IconStyle,
) -> String {
    let dp = size.px();
    let sw = size.viewbox_stroke_width();
    let mut out = String::with_capacity(bytecode.len() * 8 + 220);
    let _ = write!(
        out,
        r#"<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="{dp}dp" android:height="{dp}dp" android:viewportWidth="24" android:viewportHeight="24">"#
    );

    let mut paint = PaintMode::Stroke;
    let mut path_buf = String::new();
    let mut path_closed = false;

    for item in VectorIter::new(bytecode) {
        let Ok(cmd) = item else {
            break;
        };
        match cmd {
            VectorCmd::StyleStroke => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                paint = PaintMode::Stroke;
            }
            VectorCmd::StyleStrokeDashed { dash_q, gap_q } => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                paint = PaintMode::StrokeDashed { dash_q, gap_q };
            }
            VectorCmd::StyleFillCw => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                paint = PaintMode::FillCw;
            }
            VectorCmd::StyleFillCcw => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                paint = PaintMode::FillCcw;
            }
            VectorCmd::MoveTo { x, y } => {
                path_buf.push('M');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::LineTo { x, y } => {
                path_buf.push('L');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::QuadTo { cx, cy, x, y } => {
                path_buf.push('Q');
                fmt_num(&mut path_buf, cx);
                path_buf.push(' ');
                fmt_num(&mut path_buf, cy);
                path_buf.push(' ');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::CubicTo {
                c1x,
                c1y,
                c2x,
                c2y,
                x,
                y,
            } => {
                path_buf.push('C');
                fmt_num(&mut path_buf, c1x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, c1y);
                path_buf.push(' ');
                fmt_num(&mut path_buf, c2x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, c2y);
                path_buf.push(' ');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::ArcTo {
                rx,
                ry,
                large_arc,
                sweep,
                x,
                y,
            } => {
                path_buf.push('A');
                fmt_num(&mut path_buf, rx);
                path_buf.push(' ');
                fmt_num(&mut path_buf, ry);
                path_buf.push_str(" 0 ");
                path_buf.push(if large_arc { '1' } else { '0' });
                path_buf.push(' ');
                path_buf.push(if sweep { '1' } else { '0' });
                path_buf.push(' ');
                fmt_num(&mut path_buf, x);
                path_buf.push(' ');
                fmt_num(&mut path_buf, y);
            }
            VectorCmd::Close => {
                path_buf.push('Z');
                path_closed = true;
            }
            VectorCmd::Circle { cx, cy, r } => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                let mut d = String::new();
                push_vd_ellipse(&mut d, cx, cy, r, r);
                let mut c = true;
                push_vd_path(&mut out, &mut d, paint, style, &mut c, sw);
            }
            VectorCmd::Ellipse { cx, cy, rx, ry } => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                let mut d = String::new();
                push_vd_ellipse(&mut d, cx, cy, rx, ry);
                let mut c = true;
                push_vd_path(&mut out, &mut d, paint, style, &mut c, sw);
            }
            VectorCmd::RoundedRect { x, y, w, h, rx } => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                let mut d = String::new();
                push_vd_rounded_rect(&mut d, x, y, w, h, rx);
                let mut c = true;
                push_vd_path(&mut out, &mut d, paint, style, &mut c, sw);
            }
            VectorCmd::Dot { cx, cy } => {
                push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
                let mut d = String::new();
                let r = sw * 0.5;
                push_vd_ellipse(&mut d, cx, cy, r, r);
                let mut c = true;
                push_vd_path(&mut out, &mut d, PaintMode::FillCw, style, &mut c, sw);
            }
        }
    }

    push_vd_path(&mut out, &mut path_buf, paint, style, &mut path_closed, sw);
    out.push_str("</vector>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_bytecode_requires_move_after_style_or_shape_flush() {
        let after_style = [
            OP_MOVE_TO,
            q(4),
            q(4),
            OP_LINE_TO,
            q(20),
            q(4),
            OP_STYLE_FILL_CW,
            OP_LINE_TO,
            q(20),
            q(20),
        ];
        assert_eq!(
            validate_bytecode(&after_style),
            Err(IrError::PathCommandWithoutMove)
        );

        let after_circle = [
            OP_MOVE_TO,
            q(4),
            q(4),
            OP_LINE_TO,
            q(20),
            q(4),
            OP_CIRCLE,
            q(12),
            q(12),
            ql(4, 0),
            OP_LINE_TO,
            q(20),
            q(20),
        ];
        assert_eq!(
            validate_bytecode(&after_circle),
            Err(IrError::PathCommandWithoutMove)
        );

        let valid_after_shape = [
            OP_CIRCLE,
            q(12),
            q(12),
            ql(4, 0),
            OP_MOVE_TO,
            q(4),
            q(20),
            OP_LINE_TO,
            q(20),
            q(20),
        ];
        assert_eq!(validate_bytecode(&valid_after_shape), Ok(3));
    }
}
