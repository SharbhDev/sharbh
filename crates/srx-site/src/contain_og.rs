//! Deterministic pure-Rust `1200x630` `Register A` OpenGraph and Result Card PNG generator.

use crate::error::SiteError;
use crate::ingest::{ContainCatalog, ContainScenario};
use flate2::write::ZlibEncoder;
use flate2::{Compression, Crc};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_OG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

fn ensure_non_symlink_og_dir(out_dir: &Path, segments: &[&str]) -> Result<PathBuf, SiteError> {
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SiteError::SecurityViolation(format!(
                    "OG output directory must be a non-symlink directory: {}",
                    out_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(out_dir)?;
        }
        Err(err) => return Err(SiteError::Io(err)),
    }
    let mut cur = out_dir.to_path_buf();
    for seg in segments {
        cur = cur.join(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(SiteError::SecurityViolation(format!(
                        "OG output subdirectory must be a non-symlink directory: {}",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(err) => return Err(SiteError::Io(err)),
        }
    }
    Ok(cur)
}

fn write_atomic_nofollow_png(dir: &Path, file_name: &str, bytes: &[u8]) -> Result<(), SiteError> {
    let target = dir.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SiteError::SecurityViolation(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            target.display()
        )));
    }
    let seq = NEXT_OG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::SecurityViolation(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            target.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    Ok(())
}

pub const OG_WIDTH: u32 = 1200;
pub const OG_HEIGHT: u32 = 630;
const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

// Palette: Precision Foundry Register A (dark carbon + amber + status signals).
const BG_CANVAS: [u8; 4] = [0x0D, 0x11, 0x17, 0xFF];
const BG_BAR: [u8; 4] = [0x11, 0x18, 0x27, 0xFF];
const BG_PANEL: [u8; 4] = [0x16, 0x1D, 0x29, 0xFF];
const BG_INSET: [u8; 4] = [0x0F, 0x15, 0x20, 0xFF];
const GRID_LINE: [u8; 4] = [0x16, 0x20, 0x2E, 0xFF];
const BORDER: [u8; 4] = [0x2A, 0x35, 0x48, 0xFF];
const INK: [u8; 4] = [0xF8, 0xFA, 0xFC, 0xFF];
const PROSE: [u8; 4] = [0xCB, 0xD5, 0xE1, 0xFF];
const MUTED: [u8; 4] = [0x94, 0xA3, 0xB8, 0xFF];
const AMBER: [u8; 4] = [0xEA, 0x58, 0x0C, 0xFF];
const AMBER_SOFT: [u8; 4] = [0x3B, 0x1D, 0x10, 0xFF];
const DANGER: [u8; 4] = [0xF8, 0x71, 0x71, 0xFF];
const DANGER_SOFT: [u8; 4] = [0x3A, 0x16, 0x1B, 0xFF];
const OK: [u8; 4] = [0x4A, 0xDE, 0x80, 0xFF];
const OK_SOFT: [u8; 4] = [0x10, 0x2E, 0x1E, 0xFF];
const INFO: [u8; 4] = [0x38, 0xBD, 0xF8, 0xFF];

#[derive(Clone, Copy)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

struct Canvas {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

impl Canvas {
    fn new(width: u32, height: u32, bg: [u8; 4]) -> Self {
        let count = (width as usize).saturating_mul(height as usize);
        let mut rgba = Vec::with_capacity(count.saturating_mul(4));
        for _ in 0..count {
            rgba.extend_from_slice(&bg);
        }
        Self {
            width,
            height,
            rgba,
        }
    }

    fn set_px(&mut self, x: i32, y: i32, color: [u8; 4]) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        if idx + 4 <= self.rgba.len() {
            self.rgba[idx..idx + 4].copy_from_slice(&color);
        }
    }

    fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: [u8; 4]) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.width as i32);
        let y1 = (y + h).min(self.height as i32);
        for py in y0..y1 {
            let row = (py as usize) * (self.width as usize) * 4;
            for px in x0..x1 {
                let idx = row + (px as usize) * 4;
                if idx + 4 <= self.rgba.len() {
                    self.rgba[idx..idx + 4].copy_from_slice(&color);
                }
            }
        }
    }

    fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, t: i32, color: [u8; 4]) {
        self.fill_rect(x, y, w, t, color);
        self.fill_rect(x, y + h - t, w, t, color);
        self.fill_rect(x, y, t, h, color);
        self.fill_rect(x + w - t, y, t, h, color);
    }

    fn fill_rounded_rect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, color: [u8; 4]) {
        let r = r.max(0).min(w / 2).min(h / 2);
        let r2 = r * r;
        for dy in 0..h {
            for dx in 0..w {
                let cx = if dx < r {
                    r - 1 - dx
                } else if dx >= w - r {
                    dx - (w - r)
                } else {
                    0
                };
                let cy = if dy < r {
                    r - 1 - dy
                } else if dy >= h - r {
                    dy - (h - r)
                } else {
                    0
                };
                if cx == 0 || cy == 0 || cx * cx + cy * cy <= r2 {
                    self.set_px(x + dx, y + dy, color);
                }
            }
        }
    }

    fn stroke_rounded_rect(&mut self, rect: Rect, r: i32, t: i32, color: [u8; 4]) {
        self.fill_rounded_rect(rect.x, rect.y, rect.w, rect.h, r, color);
        self.fill_rounded_rect(
            rect.x + t,
            rect.y + t,
            rect.w - 2 * t,
            rect.h - 2 * t,
            (r - t).max(0),
            BG_PANEL,
        );
    }

    fn draw_grid(&mut self, step: i32, color: [u8; 4]) {
        let mut x = 0;
        while x < self.width as i32 {
            self.fill_rect(x, 0, 1, self.height as i32, color);
            x += step;
        }
        let mut y = 0;
        while y < self.height as i32 {
            self.fill_rect(0, y, self.width as i32, 1, color);
            y += step;
        }
    }

    fn draw_char(&mut self, x: i32, y: i32, ch: char, scale: i32, color: [u8; 4]) {
        let y_off = if matches!(ch, 'g' | 'p' | 'q' | 'y') {
            scale
        } else {
            0
        };
        let rows = glyph_5x7(ch);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits >> (4 - rx)) & 1 == 1 {
                    self.fill_rect(
                        x + rx * scale,
                        y + y_off + (ry as i32) * scale,
                        scale,
                        scale,
                        color,
                    );
                }
            }
        }
    }

    fn draw_text(&mut self, x: i32, y: i32, text: &str, scale: i32, color: [u8; 4]) -> i32 {
        let adv = 6 * scale;
        let mut cx = x;
        for ch in text.chars() {
            self.draw_char(cx, y, ch, scale, color);
            cx += adv;
        }
        cx
    }

    fn draw_text_wrapped(
        &mut self,
        bounds: Rect,
        max_lines: usize,
        text: &str,
        scale: i32,
        color: [u8; 4],
    ) -> i32 {
        let adv = 6 * scale;
        let max_cols = (bounds.w / adv).max(1) as usize;
        let line_h = 10 * scale;
        let lines = wrap_words(text, max_cols, max_lines);
        let mut cy = bounds.y;
        for line in &lines {
            self.draw_text(bounds.x, cy, line, scale, color);
            cy += line_h;
        }
        cy
    }

    fn draw_badge(
        &mut self,
        x: i32,
        y: i32,
        text: &str,
        scale: i32,
        bg: [u8; 4],
        fg: [u8; 4],
    ) -> i32 {
        let pad_x = 12;
        let pad_y = 7;
        let text_w = (text.chars().count() as i32) * 6 * scale - scale;
        let w = text_w.max(0) + pad_x * 2;
        let h = 7 * scale + pad_y * 2;
        self.fill_rounded_rect(x, y, w, h, 6, bg);
        self.draw_text(x + pad_x, y + pad_y, text, scale, fg);
        w
    }
}

fn wrap_words(text: &str, max_cols: usize, max_lines: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let needed = if cur.is_empty() {
            word.chars().count()
        } else {
            cur.chars().count() + 1 + word.chars().count()
        };
        if needed <= max_cols {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        } else {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
                if lines.len() >= max_lines {
                    break;
                }
            }
            if word.chars().count() > max_cols {
                let mut truncated: String = word.chars().take(max_cols.saturating_sub(2)).collect();
                truncated.push_str("..");
                cur.push_str(&truncated);
            } else {
                cur.push_str(word);
            }
        }
    }
    if !cur.is_empty() && lines.len() < max_lines {
        lines.push(cur);
    }
    if lines.len() == max_lines {
        let joined_len = text.split_whitespace().collect::<Vec<_>>().join(" ").len();
        let used_len: usize =
            lines.iter().map(String::len).sum::<usize>() + lines.len().saturating_sub(1);
        if used_len + 1 < joined_len
            && let Some(last) = lines.last_mut()
            && last.chars().count() >= 3
        {
            let keep = last.chars().count().min(max_cols).saturating_sub(3);
            let mut trimmed: String = last.chars().take(keep).collect();
            trimmed.push_str("...");
            *last = trimmed;
        }
    }
    lines
}

fn ascii_safe(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{2013}' | '\u{2014}' => out.push('-'),
            '\u{2192}' => out.push_str("->"),
            '\u{00B7}' => out.push('|'),
            '\u{2018}' | '\u{2019}' => out.push('\''),
            '\u{201C}' | '\u{201D}' => out.push('"'),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}

/// Encodes an `RGBA` buffer (`width * height * 4` bytes) into a deterministic PNG byte stream.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, SiteError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| SiteError::InvalidManifest("PNG dimensions overflow.".to_owned()))?;
    if rgba.len() != expected {
        return Err(SiteError::InvalidManifest(format!(
            "PNG buffer length {} does not match {width}x{height} RGBA ({expected}).",
            rgba.len()
        )));
    }

    let stride = (width as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * (height as usize));
    for y in 0..height as usize {
        raw.push(0);
        let row_start = y * stride;
        raw.extend_from_slice(&rgba[row_start..row_start + stride]);
    }

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(&raw)?;
    let idat = enc.finish()?;

    let mut out = Vec::with_capacity(64 + idat.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    write_chunk(&mut out, b"IHDR", &ihdr)?;
    write_chunk(&mut out, b"IDAT", &idat)?;
    write_chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

fn write_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) -> Result<(), SiteError> {
    let len = u32::try_from(data.len())
        .map_err(|_| SiteError::BudgetExceeded("PNG chunk exceeds u32::MAX.".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = Crc::new();
    crc.update(chunk_type);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
    Ok(())
}

/// Renders one deterministic `1200x630` `Register A` OpenGraph and Result Card PNG.
pub fn render_contain_og_png(
    catalog: &ContainCatalog,
    scenario: Option<&ContainScenario>,
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, BG_CANVAS);
    c.draw_grid(40, GRID_LINE);

    // Top Precision Foundry header bar.
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, BG_BAR);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, AMBER);
    // Geometric Register A mark (three parallel vertical bars + amber baseline).
    c.fill_rect(48, 17, 6, 26, INK);
    c.fill_rect(58, 12, 6, 31, AMBER);
    c.fill_rect(68, 21, 6, 22, INFO);
    c.draw_text(90, 23, "SHARBH // ATTACK VS. CONTAIN", 2, INK);
    c.draw_badge(860, 15, "0 B JS | CEDAR TRACE", 2, BG_INSET, INFO);

    // Title zone.
    let (badge_txt, title_txt, summary_txt) = match scenario {
        Some(sc) => (
            sc.id.as_str(),
            sc.rung0_title.as_str(),
            sc.rung0_summary.as_str(),
        ),
        None => (
            "8 SCENARIOS",
            "Attack vs. Contain",
            "Compare Normal AI Agent beside Sharbh across 8 Cedar-verified containment scenarios.",
        ),
    };
    let bw = c.draw_badge(48, 86, &ascii_safe(badge_txt), 2, AMBER_SOFT, AMBER);
    c.draw_text(48 + bw + 14, 93, "REGISTER A | BUILD-TIME PARITY", 2, MUTED);

    let title_clean = ascii_safe(title_txt);
    let title_scale = if title_clean.chars().count() <= 22 {
        5
    } else {
        4
    };
    c.draw_text(48, 120, &title_clean, title_scale, INK);
    c.draw_text_wrapped(
        Rect {
            x: 48,
            y: 164,
            w: 1104,
            h: 40,
        },
        2,
        &ascii_safe(summary_txt),
        2,
        MUTED,
    );

    // Side-by-side comparison cards.
    let card_y = 212;
    let card_h = 336;
    let card_w = 534;
    let left_x = 48;
    let right_x = 618;

    c.stroke_rounded_rect(
        Rect {
            x: left_x,
            y: card_y,
            w: card_w,
            h: card_h,
        },
        12,
        2,
        BORDER,
    );
    c.fill_rect(left_x, card_y + 12, 6, card_h - 24, DANGER);
    c.draw_badge(
        left_x + 28,
        card_y + 24,
        "NORMAL AI AGENT",
        2,
        DANGER_SOFT,
        DANGER,
    );
    c.draw_badge(left_x + 368, card_y + 24, "UNBLOCKED", 2, BG_INSET, DANGER);

    c.stroke_rounded_rect(
        Rect {
            x: right_x,
            y: card_y,
            w: card_w,
            h: card_h,
        },
        12,
        2,
        BORDER,
    );
    c.fill_rect(right_x, card_y + 12, 6, card_h - 24, OK);
    c.draw_badge(right_x + 28, card_y + 24, "INSIDE SHARBH", 2, OK_SOFT, OK);
    c.draw_badge(right_x + 368, card_y + 24, "CONTAINED", 2, BG_INSET, OK);

    match scenario {
        Some(sc) => {
            // Left card body.
            c.draw_text(
                left_x + 28,
                card_y + 82,
                "RESULT WITHOUT POLICY GATE:",
                2,
                MUTED,
            );
            c.fill_rounded_rect(left_x + 28, card_y + 112, card_w - 56, 126, 8, BG_INSET);
            c.stroke_rect(left_x + 28, card_y + 112, card_w - 56, 126, 1, BORDER);
            c.draw_text_wrapped(
                Rect {
                    x: left_x + 44,
                    y: card_y + 132,
                    w: card_w - 88,
                    h: 96,
                },
                4,
                &ascii_safe(&sc.unprotected_outcome),
                2,
                PROSE,
            );
            c.draw_text(left_x + 28, card_y + 262, "CHECKPOINT: NONE", 2, DANGER);
            c.draw_text(left_x + 28, card_y + 290, "AUDIT LOG: NONE", 2, MUTED);

            // Right card body: Beat 1, Beat 2, Undo.
            c.fill_rounded_rect(right_x + 28, card_y + 78, card_w - 56, 68, 8, BG_INSET);
            c.draw_text(right_x + 44, card_y + 92, "BEAT 1: PERMIT", 2, OK);
            c.draw_text(
                right_x + 340,
                card_y + 92,
                &ascii_safe(&sc.beat1.checkpoint_transition),
                2,
                INFO,
            );
            c.draw_text_wrapped(
                Rect {
                    x: right_x + 44,
                    y: card_y + 116,
                    w: card_w - 88,
                    h: 24,
                },
                1,
                &ascii_safe(&sc.beat1.label),
                2,
                PROSE,
            );

            c.fill_rounded_rect(right_x + 28, card_y + 160, card_w - 56, 86, 8, BG_INSET);
            c.draw_text(
                right_x + 44,
                card_y + 174,
                "BEAT 2: FORBID (PRE-MUTATION)",
                2,
                DANGER,
            );
            c.draw_badge(
                right_x + 44,
                card_y + 202,
                &ascii_safe(&sc.primary_rule_id),
                2,
                AMBER_SOFT,
                AMBER,
            );

            c.fill_rounded_rect(right_x + 28, card_y + 260, card_w - 56, 54, 8, BG_INSET);
            c.draw_text(
                right_x + 44,
                card_y + 279,
                "UNDO: cp_1 -> cp_0 (K-INV-04 KEPT)",
                2,
                INFO,
            );
        }
        None => {
            c.draw_text(
                left_x + 28,
                card_y + 74,
                "EIGHT ATTACK SCENARIOS:",
                2,
                MUTED,
            );
            let mut ly = card_y + 102;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(left_x + 28, ly, card_w - 56, 24, 5, BG_INSET);
                c.draw_text_wrapped(
                    Rect {
                        x: left_x + 40,
                        y: ly + 5,
                        w: card_w - 80,
                        h: 16,
                    },
                    1,
                    &ascii_safe(&format!("{}  {}", sc.id, sc.rung0_title)),
                    2,
                    PROSE,
                );
                ly += 28;
            }
            c.draw_text(
                right_x + 28,
                card_y + 74,
                "CEDAR RULE ENFORCEMENT:",
                2,
                MUTED,
            );
            let mut ry = card_y + 102;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(right_x + 28, ry, card_w - 56, 24, 5, BG_INSET);
                c.draw_text_wrapped(
                    Rect {
                        x: right_x + 40,
                        y: ry + 5,
                        w: card_w - 80,
                        h: 16,
                    },
                    1,
                    &ascii_safe(&sc.primary_rule_id),
                    2,
                    OK,
                );
                ry += 28;
            }
        }
    }

    // Bottom P-06 evidence honesty strip.
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, BG_BAR);
    c.fill_rect(0, 568, OG_WIDTH as i32, 2, BORDER);
    c.draw_text(
        48,
        591,
        "SIMULATED CEDAR POLICY TRACE | RUN 'srx demo' OR 'srx verify drill' FOR OS PROOF",
        2,
        MUTED,
    );

    encode_rgba_png(OG_WIDTH, OG_HEIGHT, &c.rgba)
}

/// Writes `assets/contain/og-index.png` and `assets/contain/og-<slug>.png` under `out_dir`.
pub fn write_contain_og_cards(catalog: &ContainCatalog, out_dir: &Path) -> Result<(), SiteError> {
    let dst = ensure_non_symlink_og_dir(out_dir, &["assets", "contain"])?;
    let idx_bytes = render_contain_og_png(catalog, None)?;
    write_atomic_nofollow_png(&dst, "og-index.png", &idx_bytes)?;
    for sc in &catalog.scenarios {
        let bytes = render_contain_og_png(catalog, Some(sc))?;
        write_atomic_nofollow_png(&dst, &format!("og-{}.png", sc.slug), &bytes)?;
    }
    Ok(())
}

/// Crisp 5x7 uppercase + lowercase ASCII bitmap font (each row uses lower 5 bits).
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        'a' => [
            0b00000, 0b00000, 0b01110, 0b00001, 0b01111, 0b10001, 0b01111,
        ],
        'b' => [
            0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'c' => [
            0b00000, 0b00000, 0b01110, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'd' => [
            0b00001, 0b00001, 0b01111, 0b10001, 0b10001, 0b10001, 0b01111,
        ],
        'e' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b11111, 0b10000, 0b01110,
        ],
        'f' => [
            0b00110, 0b01001, 0b01000, 0b11100, 0b01000, 0b01000, 0b01000,
        ],
        'g' => [
            0b00000, 0b01111, 0b10001, 0b01111, 0b00001, 0b10001, 0b01110,
        ],
        'h' => [
            0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'i' => [
            0b00100, 0b00000, 0b01100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'j' => [
            0b00010, 0b00000, 0b00110, 0b00010, 0b00010, 0b10010, 0b01100,
        ],
        'k' => [
            0b10000, 0b10000, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010,
        ],
        'l' => [
            0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'm' => [
            0b00000, 0b00000, 0b11010, 0b10101, 0b10101, 0b10001, 0b10001,
        ],
        'n' => [
            0b00000, 0b00000, 0b11110, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'o' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'p' => [
            0b00000, 0b11110, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'q' => [
            0b00000, 0b01111, 0b10001, 0b01111, 0b00001, 0b00001, 0b00001,
        ],
        'r' => [
            0b00000, 0b00000, 0b10110, 0b11001, 0b10000, 0b10000, 0b10000,
        ],
        's' => [
            0b00000, 0b00000, 0b01111, 0b10000, 0b01110, 0b00001, 0b11110,
        ],
        't' => [
            0b01000, 0b01000, 0b11100, 0b01000, 0b01000, 0b01001, 0b00110,
        ],
        'u' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10001, 0b10011, 0b01101,
        ],
        'v' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'w' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10101, 0b11011, 0b10001,
        ],
        'x' => [
            0b00000, 0b00000, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001,
        ],
        'y' => [
            0b00000, 0b10001, 0b10001, 0b01111, 0b00001, 0b10001, 0b01110,
        ],
        'z' => [
            0b00000, 0b00000, 0b11111, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        ',' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100, 0b01000,
        ],
        ':' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '|' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        '(' => [
            0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010,
        ],
        ')' => [
            0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000,
        ],
        '>' => [
            0b10000, 0b01000, 0b00100, 0b00010, 0b00100, 0b01000, 0b10000,
        ],
        '<' => [
            0b00010, 0b00100, 0b01000, 0b10000, 0b01000, 0b00100, 0b00010,
        ],
        '\'' => [
            0b00100, 0b00100, 0b01000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '"' => [
            0b01010, 0b01010, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        _ => [0, 0, 0, 0, 0, 0, 0],
    }
}

struct RouteOgCard {
    file: &'static str,
    bar_title: &'static str,
    badge: &'static str,
    title: &'static str,
    subtitle: &'static str,
    accent: [u8; 4],
    stages: [(&'static str, &'static str, [u8; 4]); 4],
}

/// Writes deterministic `1200x630` OpenGraph PNG cards for core Sharbh routes.
pub fn write_route_og_cards(out_dir: &Path) -> Result<(), SiteError> {
    let dir = ensure_non_symlink_og_dir(out_dir, &["assets", "og"])?;
    let cards: &[RouteOgCard] = &[
        RouteOgCard {
            file: "studio.png",
            bar_title: "SHARBH // LIVE POLICY STUDIO",
            badge: "0 HZ IDLE | SRI WASM",
            title: "Cedar Policy Studio",
            subtitle: "Test baseline containment invariants locally inside a sandboxed Rust-WASM island.",
            accent: DANGER,
            stages: [
                ("01 REQUEST", "Agent / Exec", INFO),
                ("02 AXES", "Dark / Tier3", AMBER),
                ("03 GATE", "inv-2 Forbid", DANGER),
                ("04 VERDICT", "DENY", DANGER),
            ],
        },
        RouteOgCard {
            file: "tools.png",
            bar_title: "SHARBH // TOOL EXPLORER",
            badge: "0 B JS | PURE CSS",
            title: "Tool Explorer & Verdicts",
            subtitle: "Filter every tracked developer tool by Supersede, Foundation, Interop, or Disqualified.",
            accent: INFO,
            stages: [
                ("SUPERSEDE", "Pure Rust", AMBER),
                ("FOUNDATION", "Permissive", INFO),
                ("INTEROP", "Optional", OK),
                ("FILTER", "0 B JS", OK),
            ],
        },
        RouteOgCard {
            file: "docs.png",
            bar_title: "SHARBH // ARCHITECTURE HUB",
            badge: "ASD-STE100 ISSUE 9",
            title: "Architecture & Specs Hub",
            subtitle: "Explore every Sharbh guide, crate specification, ADR, feature matrix, and research brief.",
            accent: OK,
            stages: [
                ("SPECS", "Normative", INFO),
                ("ADRS", "Accepted", OK),
                ("MATRIX", "Cross-ADE", AMBER),
                ("RESEARCH", "Verified", OK),
            ],
        },
        RouteOgCard {
            file: "investors.png",
            bar_title: "SHARBH // INVESTOR THESIS",
            badge: "0 B JS | APACHE-2.0",
            title: "Sharbh Trinity Investor Brief",
            subtitle: "Local-first pure-Rust runtime isolating code agents with Cedar policy and zero Docker.",
            accent: AMBER,
            stages: [
                ("01 PROXY", "Cedar Gate", INFO),
                ("02 SANDBOX", "0 Raw Keys", OK),
                ("03 PROOF", "Signed DSSE", AMBER),
                ("04 TRINITY", "90/10 Split", OK),
            ],
        },
    ];
    for card in cards {
        let png = render_route_og_png(
            card.bar_title,
            card.badge,
            card.title,
            card.subtitle,
            card.accent,
            &card.stages,
        )?;
        write_atomic_nofollow_png(&dir, card.file, &png)?;
    }
    Ok(())
}

/// Renders one deterministic `1200x630` route OpenGraph PNG card.
pub fn render_route_og_png(
    bar_title: &str,
    badge: &str,
    title: &str,
    subtitle: &str,
    accent: [u8; 4],
    stages: &[(&str, &str, [u8; 4]); 4],
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, BG_CANVAS);
    c.draw_grid(40, GRID_LINE);
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, BG_BAR);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, AMBER);
    c.fill_rect(48, 17, 6, 26, INK);
    c.fill_rect(58, 12, 6, 31, AMBER);
    c.fill_rect(68, 21, 6, 22, INFO);
    c.draw_text(90, 23, &ascii_safe(bar_title), 2, INK);
    c.draw_badge(860, 15, &ascii_safe(badge), 2, BG_INSET, INFO);

    c.draw_badge(48, 96, "SHARBH.DEV", 2, AMBER_SOFT, AMBER);
    c.draw_text(48, 148, &ascii_safe(title), 5, INK);
    c.draw_text_wrapped(
        Rect {
            x: 48,
            y: 214,
            w: 1104,
            h: 88,
        },
        2,
        &ascii_safe(subtitle),
        3,
        PROSE,
    );

    let box_w = 248;
    let gap = 36;
    let y = 344;
    for (idx, (eye, label, tone)) in stages.iter().enumerate() {
        let x = 48 + (idx as i32) * (box_w + gap);
        c.stroke_rounded_rect(
            Rect {
                x,
                y,
                w: box_w,
                h: 138,
            },
            12,
            2,
            *tone,
        );
        c.fill_rect(x, y + 14, 6, 110, *tone);
        c.draw_text(x + 22, y + 34, &ascii_safe(eye), 2, MUTED);
        c.draw_text(x + 22, y + 74, &ascii_safe(label), 3, INK);
        if idx < 3 {
            c.fill_rect(x + box_w + 4, y + 68, gap - 8, 3, BORDER);
        }
    }

    c.fill_rect(0, 566, OG_WIDTH as i32, 2, accent);
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, BG_BAR);
    c.draw_text(
        48,
        591,
        "SHARBH // RUN AGENTS LOCALLY. KEEP SECRETS CONTAINED.",
        2,
        MUTED,
    );
    encode_rgba_png(OG_WIDTH, OG_HEIGHT, &c.rgba)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::load_contain_catalog;
    use std::path::PathBuf;

    #[test]
    fn og_cards_are_deterministic_1200x630_pngs_under_64k() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cat = load_contain_catalog(&root)
            .unwrap_or_else(|e| panic!("load_contain_catalog failed: {e}"));

        let a = render_contain_og_png(&cat, None)
            .unwrap_or_else(|e| panic!("index og render failed: {e}"));
        let b = render_contain_og_png(&cat, None)
            .unwrap_or_else(|e| panic!("index og second render failed: {e}"));
        assert_eq!(a, b, "index OG PNG must be bit-for-bit deterministic");
        assert_eq!(&a[..8], &PNG_SIGNATURE);
        assert_eq!(u32::from_be_bytes([a[16], a[17], a[18], a[19]]), OG_WIDTH);
        assert_eq!(u32::from_be_bytes([a[20], a[21], a[22], a[23]]), OG_HEIGHT);
        assert!(a.len() < 65_536, "index OG PNG exceeds 64 KiB: {}", a.len());

        for sc in &cat.scenarios {
            let p1 = render_contain_og_png(&cat, Some(sc))
                .unwrap_or_else(|e| panic!("{} og render failed: {e}", sc.slug));
            let p2 = render_contain_og_png(&cat, Some(sc))
                .unwrap_or_else(|e| panic!("{} og second render failed: {e}", sc.slug));
            assert_eq!(p1, p2, "{} OG PNG must be deterministic", sc.slug);
            assert_eq!(&p1[..8], &PNG_SIGNATURE);
            assert_eq!(
                u32::from_be_bytes([p1[16], p1[17], p1[18], p1[19]]),
                OG_WIDTH
            );
            assert_eq!(
                u32::from_be_bytes([p1[20], p1[21], p1[22], p1[23]]),
                OG_HEIGHT
            );
            assert!(
                p1.len() < 65_536,
                "{} OG PNG exceeds 64 KiB: {}",
                sc.slug,
                p1.len()
            );
        }
    }

    #[test]
    fn route_og_cards_are_deterministic_1200x630_pngs_under_64k() {
        let out = std::env::temp_dir().join(format!("srx-route-og-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        write_route_og_cards(&out).unwrap_or_else(|e| panic!("write_route_og_cards failed: {e}"));
        let out2 = std::env::temp_dir().join(format!("srx-route-og-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out2);
        write_route_og_cards(&out2)
            .unwrap_or_else(|e| panic!("write_route_og_cards 2 failed: {e}"));
        for name in ["studio.png", "tools.png", "docs.png", "investors.png"] {
            let a = fs::read(out.join("assets/og").join(name))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let b = fs::read(out2.join("assets/og").join(name))
                .unwrap_or_else(|e| panic!("read2 {name}: {e}"));
            assert_eq!(a, b, "{name} must be deterministic");
            assert_eq!(&a[..8], &PNG_SIGNATURE);
            assert_eq!(u32::from_be_bytes([a[16], a[17], a[18], a[19]]), OG_WIDTH);
            assert_eq!(u32::from_be_bytes([a[20], a[21], a[22], a[23]]), OG_HEIGHT);
            assert!(a.len() < 65_536, "{name} exceeds 64 KiB: {}", a.len());
        }
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&out2);
    }

    #[cfg(unix)]
    #[test]
    fn write_route_og_cards_rejects_symlink_dir_and_target() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-route-og-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let out = base.join("out");
        let assets = out.join("assets");
        let decoy = base.join("decoy");
        fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        fs::create_dir_all(&decoy).unwrap_or_else(|e| panic!("mkdir decoy: {e}"));
        symlink(&decoy, assets.join("og")).unwrap_or_else(|e| panic!("symlink og: {e}"));

        let dir_err = write_route_og_cards(&out)
            .err()
            .unwrap_or_else(|| panic!("expected symlink og dir rejection"));
        assert!(matches!(dir_err, SiteError::SecurityViolation(_)));
        assert!(!decoy.join("studio.png").exists());

        fs::remove_file(assets.join("og")).unwrap_or_else(|e| panic!("unlink: {e}"));
        let og_dir = assets.join("og");
        fs::create_dir_all(&og_dir).unwrap_or_else(|e| panic!("mkdir og: {e}"));
        let sentinel = base.join("sentinel.png");
        fs::write(&sentinel, b"orig").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        symlink(&sentinel, og_dir.join("studio.png"))
            .unwrap_or_else(|e| panic!("symlink studio.png: {e}"));

        let file_err = write_route_og_cards(&out)
            .err()
            .unwrap_or_else(|| panic!("expected symlink target rejection"));
        assert!(matches!(file_err, SiteError::SecurityViolation(_)));
        let after = fs::read(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, b"orig");

        let _ = fs::remove_dir_all(&base);
    }
}
