//! Deterministic pure-Rust `1200x630` `Register A` OpenGraph and Result Card PNG generator.

use crate::error::SiteError;
use crate::ingest::{ContainCatalog, ContainScenario};
use crate::og_card::{Canvas, OgCardError, Rect, Rgb, sanitize_ascii_prose};
use srx_docgen::tokens::BrandTokens;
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

pub use crate::og_card::{OG_HEIGHT, OG_WIDTH};

/// Register A OpenGraph palette derived from `sharbh-dark` in `BrandTokens`.
#[derive(Debug, Clone, Copy)]
pub struct ContainOgPalette {
    pub bg_canvas: Rgb,
    pub bg_bar: Rgb,
    pub bg_panel: Rgb,
    pub bg_inset: Rgb,
    pub grid_line: Rgb,
    pub border: Rgb,
    pub ink: Rgb,
    pub prose: Rgb,
    pub muted: Rgb,
    pub amber: Rgb,
    pub amber_soft: Rgb,
    pub danger: Rgb,
    pub danger_soft: Rgb,
    pub ok: Rgb,
    pub ok_soft: Rgb,
    pub info: Rgb,
}

fn mix_rgb(a: Rgb, b: Rgb, a_weight: u16, total: u16) -> Rgb {
    let b_weight = total.saturating_sub(a_weight);
    [
        ((u16::from(a[0]) * a_weight + u16::from(b[0]) * b_weight) / total) as u8,
        ((u16::from(a[1]) * a_weight + u16::from(b[1]) * b_weight) / total) as u8,
        ((u16::from(a[2]) * a_weight + u16::from(b[2]) * b_weight) / total) as u8,
    ]
}

impl ContainOgPalette {
    /// Derives the Register A OpenGraph palette from `sharbh-dark` in `BrandTokens`.
    pub fn from_tokens(tokens: &BrandTokens) -> Result<Self, SiteError> {
        let theme = tokens.themes.get("sharbh-dark").ok_or_else(|| {
            SiteError::InvalidManifest(
                "contain_og requires theme 'sharbh-dark' in BrandTokens.".to_owned(),
            )
        })?;
        let get = |key: &str| -> Result<Rgb, SiteError> {
            theme
                .chrome
                .get(key)
                .map(|c| [c.rgb.r, c.rgb.g, c.rgb.b])
                .ok_or_else(|| {
                    SiteError::InvalidManifest(format!(
                        "contain_og requires chrome.{key} in theme 'sharbh-dark'."
                    ))
                })
        };
        let bg_canvas = get("bg_canvas")?;
        let bg_recessed = get("bg_recessed")?;
        let bg_elevated = get("bg_elevated")?;
        let bg_overlay = get("bg_overlay")?;
        let border_subtle = get("border_subtle")?;
        let ink = get("fg_primary")?;
        let prose = get("fg_secondary")?;
        let muted = get("fg_muted")?;
        let amber = get("accent_primary")?;
        let danger = get("status_fail")?;
        let ok = get("status_pass")?;
        let info = get("status_info")?;
        Ok(Self {
            bg_canvas,
            bg_bar: bg_recessed,
            bg_panel: bg_elevated,
            bg_inset: mix_rgb(bg_recessed, bg_canvas, 3, 4),
            grid_line: mix_rgb(bg_canvas, bg_overlay, 1, 2),
            border: mix_rgb(bg_overlay, border_subtle, 1, 2),
            ink,
            prose,
            muted,
            amber,
            amber_soft: mix_rgb(bg_canvas, amber, 4, 5),
            danger,
            danger_soft: mix_rgb(bg_canvas, danger, 4, 5),
            ok,
            ok_soft: mix_rgb(bg_canvas, ok, 5, 6),
            info,
        })
    }
}

fn map_og_err(err: OgCardError) -> SiteError {
    match err {
        OgCardError::ForbiddenToken { .. } => SiteError::SecurityViolation(err.to_string()),
        other => SiteError::InvalidManifest(other.to_string()),
    }
}

/// Renders one deterministic `1200x630` `Register A` OpenGraph and Result Card PNG.
pub fn render_contain_og_png(
    catalog: &ContainCatalog,
    scenario: Option<&ContainScenario>,
    pal: &ContainOgPalette,
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, pal.bg_canvas);
    c.draw_grid(40, pal.grid_line);
    let max_right = (OG_WIDTH as i32) - 48;

    // Top Precision Foundry header bar.
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, pal.bg_bar);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, pal.amber);
    // Geometric Register A mark (three parallel vertical bars + amber baseline).
    c.fill_rect(48, 17, 6, 26, pal.ink);
    c.fill_rect(58, 12, 6, 31, pal.amber);
    c.fill_rect(68, 21, 6, 22, pal.info);
    c.draw_text_checked(90, 23, "SHARBH // ATTACK VS. CONTAIN", 2, 850, pal.ink)
        .map_err(map_og_err)?;
    c.draw_badge(860, 15, "0 B JS | CEDAR TRACE", 2, pal.bg_inset, pal.info)
        .map_err(map_og_err)?;

    // Title zone.
    let (badge_txt, title_txt, summary_txt) = match scenario {
        Some(sc) => (
            sc.id.as_str(),
            sc.rung0_title.as_str(),
            sc.rung0_summary.as_str(),
        ),
        None => (
            "12 SCENARIOS",
            "Attack vs. Contain",
            "Compare Normal AI Agent beside Sharbh across 12 Cedar-verified containment scenarios.",
        ),
    };
    let bw = c
        .draw_badge(
            48,
            86,
            &sanitize_ascii_prose(badge_txt),
            2,
            pal.amber_soft,
            pal.amber,
        )
        .map_err(map_og_err)?;
    c.draw_text_checked(
        48 + bw + 14,
        93,
        "REGISTER A | BUILD-TIME PARITY",
        2,
        max_right,
        pal.muted,
    )
    .map_err(map_og_err)?;

    let title_clean = sanitize_ascii_prose(title_txt);
    let title_scale = if title_clean.chars().count() <= 22 {
        5
    } else {
        4
    };
    c.draw_text_checked(48, 120, &title_clean, title_scale, max_right, pal.ink)
        .map_err(map_og_err)?;
    c.draw_text_wrapped(
        Rect {
            x: 48,
            y: 164,
            w: 1104,
            h: 40,
        },
        2,
        &sanitize_ascii_prose(summary_txt),
        2,
        pal.muted,
    )
    .map_err(map_og_err)?;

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
        pal.border,
        pal.bg_panel,
    );
    c.fill_rect(left_x, card_y + 12, 6, card_h - 24, pal.danger);
    c.draw_badge(
        left_x + 28,
        card_y + 24,
        "NORMAL AI AGENT",
        2,
        pal.danger_soft,
        pal.danger,
    )
    .map_err(map_og_err)?;
    c.draw_badge(
        left_x + 368,
        card_y + 24,
        "UNBLOCKED",
        2,
        pal.bg_inset,
        pal.danger,
    )
    .map_err(map_og_err)?;

    c.stroke_rounded_rect(
        Rect {
            x: right_x,
            y: card_y,
            w: card_w,
            h: card_h,
        },
        12,
        2,
        pal.border,
        pal.bg_panel,
    );
    c.fill_rect(right_x, card_y + 12, 6, card_h - 24, pal.ok);
    c.draw_badge(
        right_x + 28,
        card_y + 24,
        "INSIDE SHARBH",
        2,
        pal.ok_soft,
        pal.ok,
    )
    .map_err(map_og_err)?;
    c.draw_badge(
        right_x + 368,
        card_y + 24,
        "CONTAINED",
        2,
        pal.bg_inset,
        pal.ok,
    )
    .map_err(map_og_err)?;

    match scenario {
        Some(sc) => {
            let left_right = left_x + card_w - 28;
            let right_right = right_x + card_w - 28;
            // Left card body.
            c.draw_text_checked(
                left_x + 28,
                card_y + 82,
                "RESULT WITHOUT POLICY GATE:",
                2,
                left_right,
                pal.muted,
            )
            .map_err(map_og_err)?;
            c.fill_rounded_rect(left_x + 28, card_y + 112, card_w - 56, 126, 8, pal.bg_inset);
            c.stroke_rect(left_x + 28, card_y + 112, card_w - 56, 126, 1, pal.border);
            c.draw_text_wrapped(
                Rect {
                    x: left_x + 44,
                    y: card_y + 132,
                    w: card_w - 88,
                    h: 96,
                },
                4,
                &sanitize_ascii_prose(&sc.unprotected_outcome),
                2,
                pal.prose,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                left_x + 28,
                card_y + 262,
                "CHECKPOINT: NONE",
                2,
                left_right,
                pal.danger,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                left_x + 28,
                card_y + 290,
                "AUDIT LOG: NONE",
                2,
                left_right,
                pal.muted,
            )
            .map_err(map_og_err)?;

            // Right card body: Beat 1, Beat 2, Undo.
            c.fill_rounded_rect(right_x + 28, card_y + 78, card_w - 56, 68, 8, pal.bg_inset);
            c.draw_text_checked(
                right_x + 44,
                card_y + 92,
                "BEAT 1: PERMIT",
                2,
                right_x + 330,
                pal.ok,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                right_x + 340,
                card_y + 92,
                &sanitize_ascii_prose(&sc.beat1.checkpoint_transition),
                2,
                right_right,
                pal.info,
            )
            .map_err(map_og_err)?;
            c.draw_text_wrapped(
                Rect {
                    x: right_x + 44,
                    y: card_y + 116,
                    w: card_w - 88,
                    h: 24,
                },
                1,
                &sanitize_ascii_prose(&sc.beat1.label),
                2,
                pal.prose,
            )
            .map_err(map_og_err)?;

            c.fill_rounded_rect(right_x + 28, card_y + 160, card_w - 56, 86, 8, pal.bg_inset);
            c.draw_text_checked(
                right_x + 44,
                card_y + 174,
                "BEAT 2: FORBID (PRE-MUTATION)",
                2,
                right_right,
                pal.danger,
            )
            .map_err(map_og_err)?;
            c.draw_badge(
                right_x + 44,
                card_y + 202,
                &sanitize_ascii_prose(&sc.primary_rule_id),
                2,
                pal.amber_soft,
                pal.amber,
            )
            .map_err(map_og_err)?;

            c.fill_rounded_rect(right_x + 28, card_y + 260, card_w - 56, 54, 8, pal.bg_inset);
            c.draw_text_checked(
                right_x + 44,
                card_y + 279,
                "UNDO: cp_1 -> cp_0 (K-INV-04 KEPT)",
                2,
                right_right,
                pal.info,
            )
            .map_err(map_og_err)?;
        }
        None => {
            let left_right = left_x + card_w - 28;
            let right_right = right_x + card_w - 28;
            c.draw_text_checked(
                left_x + 28,
                card_y + 68,
                "TWELVE ATTACK SCENARIOS:",
                2,
                left_right,
                pal.muted,
            )
            .map_err(map_og_err)?;
            let mut ly = card_y + 94;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(left_x + 28, ly, card_w - 56, 18, 4, pal.bg_inset);
                c.draw_text_wrapped(
                    Rect {
                        x: left_x + 40,
                        y: ly + 2,
                        w: card_w - 80,
                        h: 16,
                    },
                    1,
                    &sanitize_ascii_prose(&format!("{}  {}", sc.id, sc.rung0_title)),
                    2,
                    pal.prose,
                )
                .map_err(map_og_err)?;
                ly += 20;
            }
            c.draw_text_checked(
                right_x + 28,
                card_y + 68,
                "CEDAR RULE ENFORCEMENT:",
                2,
                right_right,
                pal.muted,
            )
            .map_err(map_og_err)?;
            let mut ry = card_y + 94;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(right_x + 28, ry, card_w - 56, 18, 4, pal.bg_inset);
                c.draw_text_wrapped(
                    Rect {
                        x: right_x + 40,
                        y: ry + 2,
                        w: card_w - 80,
                        h: 16,
                    },
                    1,
                    &sanitize_ascii_prose(&sc.primary_rule_id),
                    2,
                    pal.ok,
                )
                .map_err(map_og_err)?;
                ry += 20;
            }
        }
    }

    // Bottom P-06 evidence honesty strip.
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, pal.bg_bar);
    c.fill_rect(0, 568, OG_WIDTH as i32, 2, pal.border);
    c.draw_text_checked(
        48,
        591,
        "SIMULATED CEDAR POLICY TRACE | RUN 'srx demo' OR 'srx verify drill' FOR OS PROOF",
        2,
        max_right,
        pal.muted,
    )
    .map_err(map_og_err)?;

    c.encode_png().map_err(map_og_err)
}

/// Writes `assets/contain/og-index.png` and `assets/contain/og-<slug>.png` under `out_dir`.
pub fn write_contain_og_cards(
    catalog: &ContainCatalog,
    out_dir: &Path,
    tokens: &BrandTokens,
) -> Result<(), SiteError> {
    let pal = ContainOgPalette::from_tokens(tokens)?;
    let dst = ensure_non_symlink_og_dir(out_dir, &["assets", "contain"])?;
    let idx_bytes = render_contain_og_png(catalog, None, &pal)?;
    write_atomic_nofollow_png(&dst, "og-index.png", &idx_bytes)?;
    for sc in &catalog.scenarios {
        let bytes = render_contain_og_png(catalog, Some(sc), &pal)?;
        write_atomic_nofollow_png(&dst, &format!("og-{}.png", sc.slug), &bytes)?;
    }
    Ok(())
}

struct RouteOgCard {
    file: &'static str,
    bar_title: &'static str,
    badge: &'static str,
    title: &'static str,
    subtitle: &'static str,
    accent: Rgb,
    stages: [(&'static str, &'static str, Rgb); 4],
}

/// Writes deterministic `1200x630` OpenGraph PNG cards for core Sharbh routes.
pub fn write_route_og_cards(out_dir: &Path, tokens: &BrandTokens) -> Result<(), SiteError> {
    let pal = ContainOgPalette::from_tokens(tokens)?;
    let dir = ensure_non_symlink_og_dir(out_dir, &["assets", "og"])?;
    let cards: &[RouteOgCard] = &[
        RouteOgCard {
            file: "studio.png",
            bar_title: "SHARBH // DEVELOPER PROOF STUDIO",
            badge: "0 HZ IDLE | SRI WASM",
            title: "Developer Proof Studio",
            subtitle: "Test Org Lock policies, Air-Gap QR V1-V12 frames, and verified JSON grammar traces locally.",
            accent: pal.danger,
            stages: [
                ("01 REQUEST", "Agent / Exec", pal.info),
                ("02 AXES", "Dark / Tier3", pal.amber),
                ("03 GATE", "inv-2 Forbid", pal.danger),
                ("04 VERDICT", "DENY", pal.danger),
            ],
        },
        RouteOgCard {
            file: "tools.png",
            bar_title: "SHARBH // TOOL EXPLORER",
            badge: "0 B JS | PURE CSS",
            title: "Tool Explorer & Verdicts",
            subtitle: "Filter every tracked developer tool by Supersede, Foundation, Interop, or Disqualified.",
            accent: pal.info,
            stages: [
                ("SUPERSEDE", "Pure Rust", pal.amber),
                ("FOUNDATION", "Permissive", pal.info),
                ("INTEROP", "Optional", pal.ok),
                ("FILTER", "0 B JS", pal.ok),
            ],
        },
        RouteOgCard {
            file: "docs.png",
            bar_title: "SHARBH // ARCHITECTURE HUB",
            badge: "ASD-STE100 ISSUE 9",
            title: "Architecture & Specs Hub",
            subtitle: "Explore every Sharbh guide, crate specification, ADR, feature matrix, and research brief.",
            accent: pal.ok,
            stages: [
                ("SPECS", "Normative", pal.info),
                ("ADRS", "Accepted", pal.ok),
                ("MATRIX", "Cross-ADE", pal.amber),
                ("RESEARCH", "Verified", pal.ok),
            ],
        },
        RouteOgCard {
            file: "investors.png",
            bar_title: "SHARBH // INVESTOR THESIS",
            badge: "0 B JS | APACHE-2.0",
            title: "Sharbh Trika Investor Brief",
            subtitle: "Local-first Rust runtime isolating code agents with Cedar policy and zero Docker.",
            accent: pal.amber,
            stages: [
                ("01 PROXY", "Cedar Gate", pal.info),
                ("02 SANDBOX", "0 Raw Keys", pal.ok),
                ("03 PROOF", "Signed DSSE", pal.amber),
                ("04 TRIKA", "90/10 Split", pal.ok),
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
            &pal,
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
    accent: Rgb,
    stages: &[(&str, &str, Rgb); 4],
    pal: &ContainOgPalette,
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, pal.bg_canvas);
    c.draw_grid(40, pal.grid_line);
    let max_right = (OG_WIDTH as i32) - 48;
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, pal.bg_bar);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, pal.amber);
    c.fill_rect(48, 17, 6, 26, pal.ink);
    c.fill_rect(58, 12, 6, 31, pal.amber);
    c.fill_rect(68, 21, 6, 22, pal.info);
    c.draw_text_checked(90, 23, &sanitize_ascii_prose(bar_title), 2, 850, pal.ink)
        .map_err(map_og_err)?;
    c.draw_badge(
        860,
        15,
        &sanitize_ascii_prose(badge),
        2,
        pal.bg_inset,
        pal.info,
    )
    .map_err(map_og_err)?;

    c.draw_badge(48, 96, "SHARBH.DEV", 2, pal.amber_soft, pal.amber)
        .map_err(map_og_err)?;
    c.draw_text_checked(48, 148, &sanitize_ascii_prose(title), 5, max_right, pal.ink)
        .map_err(map_og_err)?;
    c.draw_text_wrapped(
        Rect {
            x: 48,
            y: 214,
            w: 1104,
            h: 88,
        },
        2,
        &sanitize_ascii_prose(subtitle),
        3,
        pal.prose,
    )
    .map_err(map_og_err)?;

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
            pal.bg_panel,
        );
        c.fill_rect(x, y + 14, 6, 110, *tone);
        c.draw_text_checked(
            x + 22,
            y + 34,
            &sanitize_ascii_prose(eye),
            2,
            x + box_w - 8,
            pal.muted,
        )
        .map_err(map_og_err)?;
        c.draw_text_checked(
            x + 22,
            y + 74,
            &sanitize_ascii_prose(label),
            3,
            x + box_w - 8,
            pal.ink,
        )
        .map_err(map_og_err)?;
        if idx < 3 {
            c.fill_rect(x + box_w + 4, y + 68, gap - 8, 3, pal.border);
        }
    }

    c.fill_rect(0, 566, OG_WIDTH as i32, 2, accent);
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, pal.bg_bar);
    c.draw_text_checked(
        48,
        591,
        "SHARBH // RUN AGENTS LOCALLY. KEEP SECRETS CONTAINED.",
        2,
        max_right,
        pal.muted,
    )
    .map_err(map_og_err)?;
    c.encode_png().map_err(map_og_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::load_contain_catalog;
    use crate::og_card::PNG_SIGNATURE;
    use srx_docgen::tokens::parse_brand_tokens;
    use std::path::PathBuf;

    fn load_test_tokens(root: &Path) -> BrandTokens {
        let manifest = fs::read_to_string(root.join("brand/tokens.toml"))
            .unwrap_or_else(|e| panic!("read brand/tokens.toml failed: {e}"));
        let mut paths = Vec::new();
        for entry in fs::read_dir(root.join("brand/themes"))
            .unwrap_or_else(|e| panic!("read brand/themes failed: {e}"))
        {
            let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
                paths.push(path);
            }
        }
        paths.sort();
        let mut entries = Vec::new();
        for path in paths {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
            entries.push((rel, text));
        }
        let refs: Vec<(&str, &str)> = entries
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        parse_brand_tokens(&manifest, &refs)
            .unwrap_or_else(|errs| panic!("parse_brand_tokens failed: {errs:?}"))
    }

    #[test]
    fn og_cards_are_deterministic_1200x630_pngs_under_64k() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cat = load_contain_catalog(&root)
            .unwrap_or_else(|e| panic!("load_contain_catalog failed: {e}"));
        let tokens = load_test_tokens(&root);
        let pal = ContainOgPalette::from_tokens(&tokens)
            .unwrap_or_else(|e| panic!("palette from tokens failed: {e}"));

        let a = render_contain_og_png(&cat, None, &pal)
            .unwrap_or_else(|e| panic!("index og render failed: {e}"));
        let b = render_contain_og_png(&cat, None, &pal)
            .unwrap_or_else(|e| panic!("index og second render failed: {e}"));
        assert_eq!(a, b, "index OG PNG must be bit-for-bit deterministic");
        assert_eq!(&a[..8], &PNG_SIGNATURE);
        assert_eq!(u32::from_be_bytes([a[16], a[17], a[18], a[19]]), OG_WIDTH);
        assert_eq!(u32::from_be_bytes([a[20], a[21], a[22], a[23]]), OG_HEIGHT);
        assert_eq!(a[25], 2, "OG PNG must use RGB8 color type");
        assert!(a.len() < 65_536, "index OG PNG exceeds 64 KiB: {}", a.len());

        for sc in &cat.scenarios {
            let p1 = render_contain_og_png(&cat, Some(sc), &pal)
                .unwrap_or_else(|e| panic!("{} og render failed: {e}", sc.slug));
            let p2 = render_contain_og_png(&cat, Some(sc), &pal)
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
            assert_eq!(p1[25], 2, "{} OG PNG must use RGB8 color type", sc.slug);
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
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tokens = load_test_tokens(&root);
        let out = std::env::temp_dir().join(format!("srx-route-og-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        write_route_og_cards(&out, &tokens)
            .unwrap_or_else(|e| panic!("write_route_og_cards failed: {e}"));
        let out2 = std::env::temp_dir().join(format!("srx-route-og-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out2);
        write_route_og_cards(&out2, &tokens)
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
            assert_eq!(a[25], 2, "{name} must use RGB8 color type");
            assert!(a.len() < 65_536, "{name} exceeds 64 KiB: {}", a.len());
        }
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&out2);
    }

    #[test]
    fn register_a_social_kit_assets_exist_and_have_valid_signatures() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let avatar = fs::read(root.join("brand/social/avatar-mark-512.png"))
            .unwrap_or_else(|e| panic!("missing Register A avatar: {e}"));
        assert!(avatar.starts_with(&PNG_SIGNATURE));
        let og = fs::read(root.join("brand/social/og-foundry-1200x630.jpg"))
            .unwrap_or_else(|e| panic!("missing Register A foundry OG: {e}"));
        assert!(og.starts_with(b"\xFF\xD8\xFF"));
    }

    #[cfg(unix)]
    #[test]
    fn write_route_og_cards_rejects_symlink_dir_and_target() {
        use std::os::unix::fs::symlink;

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tokens = load_test_tokens(&root);
        let base = std::env::temp_dir().join(format!("srx-route-og-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let out = base.join("out");
        let assets = out.join("assets");
        let decoy = base.join("decoy");
        fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        fs::create_dir_all(&decoy).unwrap_or_else(|e| panic!("mkdir decoy: {e}"));
        symlink(&decoy, assets.join("og")).unwrap_or_else(|e| panic!("symlink og: {e}"));

        let dir_err = write_route_og_cards(&out, &tokens)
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

        let file_err = write_route_og_cards(&out, &tokens)
            .err()
            .unwrap_or_else(|| panic!("expected symlink target rejection"));
        assert!(matches!(file_err, SiteError::SecurityViolation(_)));
        let after = fs::read(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, b"orig");

        let _ = fs::remove_dir_all(&base);
    }
}
