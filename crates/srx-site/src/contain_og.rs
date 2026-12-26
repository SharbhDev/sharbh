//! Deterministic pure-Rust `1200x630` `Register A` OpenGraph and Result Card PNG generator.

use crate::error::SiteError;
use crate::ingest::{ContainCatalog, ContainScenario};
use crate::og_card::{Canvas, OgCardError, Rect, Rgb, sanitize_ascii_prose};
use std::fs;
use std::path::Path;

pub use crate::og_card::{OG_HEIGHT, OG_WIDTH};

// Palette: Precision Foundry Register A (dark carbon + amber + status signals).
const BG_CANVAS: Rgb = [0x0D, 0x11, 0x17];
const BG_BAR: Rgb = [0x11, 0x18, 0x27];
const BG_PANEL: Rgb = [0x16, 0x1D, 0x29];
const BG_INSET: Rgb = [0x0F, 0x15, 0x20];
const GRID_LINE: Rgb = [0x16, 0x20, 0x2E];
const BORDER: Rgb = [0x2A, 0x35, 0x48];
const INK: Rgb = [0xF8, 0xFA, 0xFC];
const PROSE: Rgb = [0xCB, 0xD5, 0xE1];
const MUTED: Rgb = [0x94, 0xA3, 0xB8];
const AMBER: Rgb = [0xEA, 0x58, 0x0C];
const AMBER_SOFT: Rgb = [0x3B, 0x1D, 0x10];
const DANGER: Rgb = [0xF8, 0x71, 0x71];
const DANGER_SOFT: Rgb = [0x3A, 0x16, 0x1B];
const OK: Rgb = [0x4A, 0xDE, 0x80];
const OK_SOFT: Rgb = [0x10, 0x2E, 0x1E];
const INFO: Rgb = [0x38, 0xBD, 0xF8];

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
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, BG_CANVAS);
    c.draw_grid(40, GRID_LINE);
    let max_right = (OG_WIDTH as i32) - 48;

    // Top Precision Foundry header bar.
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, BG_BAR);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, AMBER);
    // Geometric Register A mark (three parallel vertical bars + amber baseline).
    c.fill_rect(48, 17, 6, 26, INK);
    c.fill_rect(58, 12, 6, 31, AMBER);
    c.fill_rect(68, 21, 6, 22, INFO);
    c.draw_text_checked(90, 23, "SHARBH // ATTACK VS. CONTAIN", 2, 850, INK)
        .map_err(map_og_err)?;
    c.draw_badge(860, 15, "0 B JS | CEDAR TRACE", 2, BG_INSET, INFO)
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
            AMBER_SOFT,
            AMBER,
        )
        .map_err(map_og_err)?;
    c.draw_text_checked(
        48 + bw + 14,
        93,
        "REGISTER A | BUILD-TIME PARITY",
        2,
        max_right,
        MUTED,
    )
    .map_err(map_og_err)?;

    let title_clean = sanitize_ascii_prose(title_txt);
    let title_scale = if title_clean.chars().count() <= 22 {
        5
    } else {
        4
    };
    c.draw_text_checked(48, 120, &title_clean, title_scale, max_right, INK)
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
        MUTED,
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
        BORDER,
        BG_PANEL,
    );
    c.fill_rect(left_x, card_y + 12, 6, card_h - 24, DANGER);
    c.draw_badge(
        left_x + 28,
        card_y + 24,
        "NORMAL AI AGENT",
        2,
        DANGER_SOFT,
        DANGER,
    )
    .map_err(map_og_err)?;
    c.draw_badge(left_x + 368, card_y + 24, "UNBLOCKED", 2, BG_INSET, DANGER)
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
        BORDER,
        BG_PANEL,
    );
    c.fill_rect(right_x, card_y + 12, 6, card_h - 24, OK);
    c.draw_badge(right_x + 28, card_y + 24, "INSIDE SHARBH", 2, OK_SOFT, OK)
        .map_err(map_og_err)?;
    c.draw_badge(right_x + 368, card_y + 24, "CONTAINED", 2, BG_INSET, OK)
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
                MUTED,
            )
            .map_err(map_og_err)?;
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
                &sanitize_ascii_prose(&sc.unprotected_outcome),
                2,
                PROSE,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                left_x + 28,
                card_y + 262,
                "CHECKPOINT: NONE",
                2,
                left_right,
                DANGER,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                left_x + 28,
                card_y + 290,
                "AUDIT LOG: NONE",
                2,
                left_right,
                MUTED,
            )
            .map_err(map_og_err)?;

            // Right card body: Beat 1, Beat 2, Undo.
            c.fill_rounded_rect(right_x + 28, card_y + 78, card_w - 56, 68, 8, BG_INSET);
            c.draw_text_checked(
                right_x + 44,
                card_y + 92,
                "BEAT 1: PERMIT",
                2,
                right_x + 330,
                OK,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                right_x + 340,
                card_y + 92,
                &sanitize_ascii_prose(&sc.beat1.checkpoint_transition),
                2,
                right_right,
                INFO,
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
                PROSE,
            )
            .map_err(map_og_err)?;

            c.fill_rounded_rect(right_x + 28, card_y + 160, card_w - 56, 86, 8, BG_INSET);
            c.draw_text_checked(
                right_x + 44,
                card_y + 174,
                "BEAT 2: FORBID (PRE-MUTATION)",
                2,
                right_right,
                DANGER,
            )
            .map_err(map_og_err)?;
            c.draw_badge(
                right_x + 44,
                card_y + 202,
                &sanitize_ascii_prose(&sc.primary_rule_id),
                2,
                AMBER_SOFT,
                AMBER,
            )
            .map_err(map_og_err)?;

            c.fill_rounded_rect(right_x + 28, card_y + 260, card_w - 56, 54, 8, BG_INSET);
            c.draw_text_checked(
                right_x + 44,
                card_y + 279,
                "UNDO: cp_1 -> cp_0 (K-INV-04 KEPT)",
                2,
                right_right,
                INFO,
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
                MUTED,
            )
            .map_err(map_og_err)?;
            let mut ly = card_y + 94;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(left_x + 28, ly, card_w - 56, 18, 4, BG_INSET);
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
                    PROSE,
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
                MUTED,
            )
            .map_err(map_og_err)?;
            let mut ry = card_y + 94;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(right_x + 28, ry, card_w - 56, 18, 4, BG_INSET);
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
                    OK,
                )
                .map_err(map_og_err)?;
                ry += 20;
            }
        }
    }

    // Bottom P-06 evidence honesty strip.
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, BG_BAR);
    c.fill_rect(0, 568, OG_WIDTH as i32, 2, BORDER);
    c.draw_text_checked(
        48,
        591,
        "SIMULATED CEDAR POLICY TRACE | RUN 'srx demo' OR 'srx verify drill' FOR OS PROOF",
        2,
        max_right,
        MUTED,
    )
    .map_err(map_og_err)?;

    c.encode_png().map_err(map_og_err)
}

/// Writes `assets/contain/og-index.png` and `assets/contain/og-<slug>.png` under `out_dir`.
pub fn write_contain_og_cards(catalog: &ContainCatalog, out_dir: &Path) -> Result<(), SiteError> {
    let dst = out_dir.join("assets/contain");
    fs::create_dir_all(&dst)?;
    let idx_bytes = render_contain_og_png(catalog, None)?;
    fs::write(dst.join("og-index.png"), idx_bytes)?;
    for sc in &catalog.scenarios {
        let bytes = render_contain_og_png(catalog, Some(sc))?;
        fs::write(dst.join(format!("og-{}.png", sc.slug)), bytes)?;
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
pub fn write_route_og_cards(out_dir: &Path) -> Result<(), SiteError> {
    let dir = out_dir.join("assets/og");
    fs::create_dir_all(&dir)?;
    let cards: &[RouteOgCard] = &[
        RouteOgCard {
            file: "studio.png",
            bar_title: "SHARBH // DEVELOPER PROOF STUDIO",
            badge: "0 HZ IDLE | SRI WASM",
            title: "Developer Proof Studio",
            subtitle: "Test Org Lock policies, Air-Gap QR V1-V12 frames, and verified JSON grammar traces locally.",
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
            title: "Sharbh Trika Investor Brief",
            subtitle: "Local-first Rust runtime isolating code agents with Cedar policy and zero Docker.",
            accent: AMBER,
            stages: [
                ("01 PROXY", "Cedar Gate", INFO),
                ("02 SANDBOX", "0 Raw Keys", OK),
                ("03 PROOF", "Signed DSSE", AMBER),
                ("04 TRIKA", "90/10 Split", OK),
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
        fs::write(dir.join(card.file), png)?;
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
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, BG_CANVAS);
    c.draw_grid(40, GRID_LINE);
    let max_right = (OG_WIDTH as i32) - 48;
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, BG_BAR);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, AMBER);
    c.fill_rect(48, 17, 6, 26, INK);
    c.fill_rect(58, 12, 6, 31, AMBER);
    c.fill_rect(68, 21, 6, 22, INFO);
    c.draw_text_checked(90, 23, &sanitize_ascii_prose(bar_title), 2, 850, INK)
        .map_err(map_og_err)?;
    c.draw_badge(860, 15, &sanitize_ascii_prose(badge), 2, BG_INSET, INFO)
        .map_err(map_og_err)?;

    c.draw_badge(48, 96, "SHARBH.DEV", 2, AMBER_SOFT, AMBER)
        .map_err(map_og_err)?;
    c.draw_text_checked(48, 148, &sanitize_ascii_prose(title), 5, max_right, INK)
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
        PROSE,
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
            BG_PANEL,
        );
        c.fill_rect(x, y + 14, 6, 110, *tone);
        c.draw_text_checked(
            x + 22,
            y + 34,
            &sanitize_ascii_prose(eye),
            2,
            x + box_w - 8,
            MUTED,
        )
        .map_err(map_og_err)?;
        c.draw_text_checked(
            x + 22,
            y + 74,
            &sanitize_ascii_prose(label),
            3,
            x + box_w - 8,
            INK,
        )
        .map_err(map_og_err)?;
        if idx < 3 {
            c.fill_rect(x + box_w + 4, y + 68, gap - 8, 3, BORDER);
        }
    }

    c.fill_rect(0, 566, OG_WIDTH as i32, 2, accent);
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, BG_BAR);
    c.draw_text_checked(
        48,
        591,
        "SHARBH // RUN AGENTS LOCALLY. KEEP SECRETS CONTAINED.",
        2,
        max_right,
        MUTED,
    )
    .map_err(map_og_err)?;
    c.encode_png().map_err(map_og_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::load_contain_catalog;
    use crate::og_card::PNG_SIGNATURE;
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
        assert_eq!(a[25], 2, "OG PNG must use RGB8 color type");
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
}
