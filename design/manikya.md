# Sharbh Manikya (Ruby) Brand Identity

* **Author:** Sarvex ☠ Jatasra (`@sarvex`)
* **Version:** `0.0.1`
* **Status:** Proposed
* **Date:** 2026-12-26
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Brand Design System](../brand/DESIGN.md) | [Iconography](../brand/ICONOGRAPHY.md) | [Token Manifest](../brand/tokens.toml) | [Brand Spec](./brand.md) | [Surfaces Spec](../specs/surfaces.md) | [Design Index](./README.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This document specifies the visual identity update for Sharbh (`sr` / `srx`), the host ADE of the Sharbh Trika. Sharbh shifts from Obsidian Slate (`#0D1117`) and Forged Rust (`#EA580C`) to a low-chroma Manikya (ruby) canvas and a molten-gold accent on `sharbh-dark`, `sharbh-light`, and `sharbh.dev`.

Both Trika wing hues stay unchanged in Sharbh. The viewer-left wing stays Emerald (Shulni). The viewer-right wing stays Sapphire (Prangri). Register A Foundry assets and `mark.svg` core accents use Manikya (ruby). Register B mythological artwork (`hero.jpg`, `face.jpg`, `trinity-banner.jpg`) stays unchanged inside fixed dark frames.

The prior Obsidian Slate and Forged Rust palette moves into the built-in `loha` (iron-slate) family. Users reach it with `forge` and `slate` aliases. This design retires `nalanda` and aliases it to `patra`. That move keeps `10` families, `22` themes, and `44` CVD states.

This document is a technical feature specification. It is exempt from the six strategic-doc frameworks listed in [AGENTS.md](../AGENTS.md).

### Key Terms

| Term | Definition |
| :--- | :--- |
| `10` / `22` / `44` contract | `10` families x `2` polarities plus `hc-dark` and `hc-light` = `22` themes; normal plus CVD = `44` states. |
| `RGB565` | `16`-bit display format (`r5/g6/b5`) for `DRM_FORMAT_C8` / `srx-sbc`; `b5 > g6 / 2` preserves blue over green. |
| `ΔE_OK` | OKLab Euclidean distance; `0.12` is the Machado categorical target, and `0.020`/`0.025`/`0.035`/`0.08` are pairwise floors. |
| `POLARITY_THEMES` | The `20` non-high-contrast dark and light themes. |
| `SRX_NO_PREBUILT=1` | Build flag that compiles local Rust binaries instead of a prebuilt download. |
| `STATIC_TABLE_BYTES` | Fixed `.rodata` array size (`13,164 B`) under the `20,480 B` cap. |
| `GLSL_MAX_BYTES` | Upper limit (`5,120 B`) for `srx-arcade` shader source. |
| `TOKENS_SCHEMA_SHA256` | SHA-256 digest of the canonical token manifest in `brand/tokens.toml`. |
| `srx-docgen` vs `srx-brand` | `srx-docgen` validates tokens, emits `tokens.rs`, and syncs docs/SVGs; `srx-brand` manages Foundry rasters. |
| `Trishula` / `Trinity` | `Trishula` is the central trident glyph; `Trinity` in code symbols maps to `Trika` in prose. |

See [brand/DESIGN.md](../brand/DESIGN.md), [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md), and [specs/surfaces.md](../specs/surfaces.md) for `ADE`, `Trika`, `Zone-0`, `Cedar`, `Safety Capsule`, `VER-SURF-*`, and `schema_version = 2`.

---

## The Problem

Sharbh needs a distinct identity on the host ADE and `sharbh.dev`. It must keep accessibility gates and cross-repository parity. Four defects drive this design:

1. **Inconsistent Trika identity:** `prangri.dev` uses Indranila sapphire and `shulni.dev` uses emerald obsidian. `sharbh.dev` and `sharbh-dark` use `#0D1117` slate and `#EA580C` orange, not a gemstone hue.
2. **Failure modes of red-on-red chrome:** Saturated ruby on surfaces and buttons causes five defects:
   * Primary controls collide with `status_fail`, diff deletions, and `Cedar` deny signals.
   * `brand/themes/nalanda.toml` already pairs `#240F0D` with amber `#F59E0B`, which duplicates the warm-red slot.
   * `RGB565` quantization (`5`/`6`/`5` bits) truncates `#1C080E` to `#180808`. That turns dark ruby brown.
   * Translucent red diff deletions (`diff.del_bg`) lose separation on red-tinted canvases. `srx-docgen` checks foreground contrast only.
   * Saturated ruby beside emerald and sapphire in `mark.svg` forms an RGB triad. That triad blurs at `16 px–32 px` and merges under protanopia.
3. **Hardcoded chrome tokens:** `emit_core_token_css()` in `crates/srx-site/src/theme.rs` omits default `sharbh` variables. Legacy `#0D1117` and `#EA580C` stay hardcoded in `tokens.css`, `contain_og.rs`, diagram SVGs, `srx-web`, `srx-pitch`, `srx-arcade`, `srx-flagship`, and `srx-brand`.
4. **Name collision risk:** Bare "Ruby" causes confusion with the Ruby programming language. The Sanskrit name `Manikya` (paired with `ruby` on first use) matches Prangri's `Indranila` convention.

---

## Goals

* **Manikya canvas:** Define `sharbh-dark` with hue `350°–358°` and chroma `C = 0.0220` (`#180C10`). Align all four dark elevation stops to `RGB565` where `b5 > g6 / 2`. Define `sharbh-light` as `#FFF3F7` (`L = 0.975`, `C = 0.0139`). Clear `#FFFFFF` and `#F7F1E3` by `ΔE_OK >= 0.020` in `sRGB8` and `RGB565`. Put higher chroma on chrome (`bg_recessed`, `bg_elevated`, `bg_overlay`, rails, and hero bands).
* **Non-colliding accents:** Set `sharbh-dark` `accent_primary` to `#DC820A` and `status_warn` to `#EAB308`. Both clear `safety_capsules.dark.cedar_border` (`#FDE68A`) and each other by `ΔE_OK >= 0.08` across normal and Machado CVD modes. Set `sharbh-light` `accent_primary` to `#8C4B00` (`#FFFFFF` ink) and `status_warn` to `#3B2F00`.
* **Diff-ground check:** Add `TOKEN_DIFF_WASHOUT` in `srx-docgen` for `sharbh-dark` and `sharbh-light` in Phase 1. Check `diff.add_bg`, `diff.del_bg`, `diff.change_bg`, and `cvd_overrides.diff_add_bg`. Require `min_cvd_de >= 0.035` against `bg_canvas` and `>= 0.025` against `bg_elevated` in `sRGB8` and `RGB565`.
* **Ten-family contract:** Retire `nalanda` into `[meta.deprecated_aliases]` for `patra`, `patra-dark`, and `patra-light`. Place the prior slate-and-rust palette in that slot as `loha` (`loha-dark`, `loha-light`). Alias `forge*` and `slate*` to `loha*`. Keep `FAMILY_COUNT = 10`, `THEME_COUNT = 22`, `44` CVD states, `.rodata < 20 KiB`, and the two-row `.grid-5` switcher.
* **CVD-safe emblems:** Keep the Trishula and crescent silver-white (`L >= 0.92`) between the Emerald and Sapphire wings. Limit Manikya (ruby) in `mark.svg` to the tile glow and one collar gem. Ship `mark-sm.svg` for `<= 24 px`. Pin Register B artwork inside fixed dark frames (`dual-register` mode).
* **Single-source parity:** Emit `sharbh.dev` chrome from `BrandTokens` in `srx-site`. Add `<style>` sync blocks to `topology-{dark,light}.svg`. Update `crates/srx-brand/src/lib.rs` to `#100408` canvas. Emit `(theme_slug, theme_family, schema_sha256, alias_target)` from `srx-ui` via `UiTelemetryEvent`. Extend `VER-SURF-66` to compare `SharbhDark` against `LohaDark` and `SharbhLight` against `LohaLight` in `RGB565`.
* **Safe phased rollout:** Split Phase 1 into `Commit 1A` (plumbing and scoped checks, zero visual delta) and `Commit 1B` (palette swap, SVGs, Foundry rasters, and single `sharbh.dev` deploy). Run submodule PRs and Phase 3 uploads separately.

---

## Non-Goals

* Do not regenerate Register B artwork (`hero.jpg`, `face.jpg`, `trinity-banner.jpg`) in this rollout.
* Do not alter Prangri (`Indranila`) or Shulni (`Emerald`) palettes, accent colors, or wing hues.
* Do not expand beyond `10` built-in families, `22` themes, and `44` CVD states.
* Do not weaken sealed `Zone-0` `Safety Capsule` contrast or anti-camouflage thresholds.
* Do not rename `ColorToken` Rust enum variants or break `serde` schemas.
* Do not use bare "Ruby" as the canonical token or family name.
* Do not edit `prangri` or `shulni` submodules inside Sharbh Phase 1 (tracked as follow-up PRs).
* Do not redesign `C8` capsule bank slot indices in Phase 1 (tracked as a separate ticket).
* Do not refactor `ColorToken` to take `&'static ThemeSpec` in Phase 1.
* Do not break uniform `[defaults.diff_alphas]`, normalize all `9` other families in `emit_chrome_block()`, adopt CSS `color-mix()`, snap `sharbh-light` elevation stops to `RGB565`, or retain an archived `nalanda` compiled row in Phase 1.

---

## Open Questions

None remain open. Verified color stops, `status_warn`, diff/word-diff pairs, and syntax tokens appear in [Technical Plan (Architecture)](#technical-plan-architecture). Deferred cross-repo and optional items appear in [Future Improvements](#future-improvements).

---

## Critical User Journeys (CUJs)

### CUJ 1: Zero-Config Coding and Diff Review

* **Given:** A developer opens Sharbh desktop, TUI, or `sharbh.dev` with `default_theme = "sharbh-dark"` or `"sharbh-light"`.
* **When:** The developer reads code, inspects diff deletions, opens a `Cedar` modal, and switches polarity.
* **Then:** Chrome shows Manikya (ruby) obsidian and molten gold. Code wells keep `C = 0.0220`. Diff deletions clear `bg_canvas` by `ΔE_OK >= 0.035`. `status_warn` (`#EAB308`) clears both `#DC820A` and `cedar_border` (`#FDE68A`) by `ΔE_OK >= 0.08`. All four dark stops round-trip in `RGB565` with zero drift.

### CUJ 2: Trika Recognition and Small-Icon Legibility

* **Given:** A user views `sharbh.dev`, `/brand/`, a `16 px` favicon, or the `68 px` navbar emblem under normal vision, protanopia, deuteranopia, or tritanopia.
* **When:** The user compares Sharbh beside Shulni (Emerald) and Prangri (Sapphire), then scrolls past Register B hero artwork.
* **Then:** The silver-white Trishula and crescent separate the Emerald and Sapphire wings over the Manikya tile glow (`opacity <= 0.22`) and one collar gem. `mark-sm.svg` renders flat solid fills at `<= 24 px`. Register B artwork stays inside fixed dark `.register-b-frame` containers across both polarities.

### CUJ 3: Slate Fallback and `nalanda` Alias Migration

* **Given:** A user sets `theme = "loha"` (or `forge` / `slate`) or keeps an old config with `theme = "nalanda-dark"`.
* **When:** `ThemeResolver` resolves the slug and `srx-ui` emits telemetry through `UiTelemetryEvent`.
* **Then:** `loha`, `forge`, and `slate` resolve to Obsidian Slate and Forged Rust. `nalanda-dark` resolves to `patra-dark`. `srx-ui` records `theme_slug`, `theme_family`, `schema_sha256`, and `alias_target` (`"patra-dark"`).

### CUJ 4: Automated Verification in CI

* **Given:** A maintainer edits a color token or Foundry raster asset in `sharbh`.
* **When:** `cargo xtask docs check`, `cargo xtask brand check`, `cargo xtask site check`, and `cargo xtask validate` run.
* **Then:** `srx-docgen` validates tokens and regenerates `brand/generated/tokens.rs` and SVG palette blocks. `srx-site` emits `sharbh.dev` CSS from `BrandTokens`. `srx-brand` verifies Foundry raster digests. CI fails on any hardcoded drift.

---

## Technical Plan (Architecture)

### 1. Verified Manikya Palette and Token Specification

All stops below pass the exact `OKLCH`, `delta_e_ok`, WCAG contrast, `apca_lc`, Machado (2009) protanopia/deuteranopia/tritanopia, `RGB565`, and `blend_srgb` formulas from `crates/srx-docgen/src/tokens.rs`. A new unit test in `crates/srx-docgen/tests/brand_tokens.rs` locks these checks in Git.

#### `sharbh-dark` (Manikya Obsidian + Molten Gold)

| Token | Hex | `RGB565` | `OKLCH [L, C, H]` | Contrast / APCA | Verification Margin |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `bg_recessed` | `#100408` | `#100408` | `[0.132, 0.0271, 355.9°]` | — | Step to `bg_canvas`: `ΔE_OK = 0.0410` |
| `bg_canvas` | `#180C10` | `#180C10` | `[0.173, 0.0220, 358.1°]` | — | `min_srgb = 0.0282`, `min_565 = 0.0350` (`>= 0.020`) |
| `bg_elevated` | `#211018` | `#211018` | `[0.201, 0.0316, 350.6°]` | — | Step from `bg_canvas`: `ΔE_OK = 0.0293` |
| `bg_overlay` | `#311421` | `#311421` | `[0.239, 0.0505, 353.4°]` | — | Step from `bg_elevated`: `ΔE_OK = 0.0432` |
| `fg_primary` | `#F8FAFC` | `#F7FBFF` | `[0.984, 0.0030, 247.9°]` | `18.26:1` / `Lc -104.0` | On `bg_canvas` |
| `accent_primary` | `#DC820A` | `#DE8208` | `[0.689, 0.1546, 63.3°]` | `6.59:1` (`bg_canvas`) | `min_cvd_de` vs `#FDE68A` = `0.2328`; vs `#EAB308` = `0.1071` |
| `accent_on_primary` | `#100408` | `#100408` | `[0.132, 0.0271, 355.9°]` | `6.94:1` on `#DC820A` | Exceeds `4.5:1` floor |
| `status_warn` | `#EAB308` | `#EFB208` | `[0.795, 0.1620, 86.0°]` | `>= 8.74:1` (all dark stops) | `min_cvd_de`: `0.1071` vs `#DC820A`, `0.1344` vs `cedar_border` (`#FDE68A`), `0.0870` vs `#4ADE80` |
| `diff.del_bg` (`0.26`) | `#E11D48` | `#E71C4A` | `[0.586, 0.2220, 17.6°]` | `del_fg #FDA4AF`: `7.47:1` | Blended `#4C101F` / `#531324`; `de_c = 0.0748` (`565: 0.0709`), `de_e = 0.0675` (`565: 0.0598`) |
| `diff.del_word_bg` (`0.42`) | `#F43F5E` | `#F73D5F` | — | `del_fg #FDA4AF`: `5.21:1` | `w_vs_l = 0.0879` (`>= 0.035`) |
| `diff.add_bg` (`0.26`) | `#16A34A` | `#10A24A` | — | `add_fg #86EFAC`: `9.29:1` | Blended `#17331F` / `#1E3625`; `de_c = 0.1205` (`565: 0.1073`), `de_e = 0.1080` (`565: 0.0979`) |
| `diff.add_word_bg` (`0.44`) | `#22C55E` | `#21C75A` | — | `add_fg #86EFAC`: `5.35:1` | `w_vs_l = 0.1352` (`>= 0.035`); CVD `diff_add_bg = #0369A1` (`de_c = 0.0876`, `w = #0284C7 @ 0.44`) |
| `diff.change_bg` (`0.24`) | `#D97706` | `#DE7508` | — | `change_fg #FEF08A`: `10.98:1` | Blended `#46260E` / `#4D2914`; `de_c = 0.1280` (`565: 0.1206`), `de_e = 0.1213` (`565: 0.1174`) |
| `diff.change_word_bg` (`0.42`) | `#F59E0B` | `#F79E08` | — | `change_fg #FEF08A`: `6.29:1` | `w_vs_l = 0.1399` (`>= 0.035`) |

All four dark elevation stops satisfy `b5 > g6 / 2` and round-trip in `RGB565` with zero drift: `#100408` (`2/1/1`), `#180C10` (`3/3/2`), `#211018` (`4/4/3`), and `#311421` (`6/5/4`).

#### `sharbh-light` (Manikya Alabaster-Rose + Bronze)

| Token | Hex | `RGB565` | `OKLCH [L, C, H]` | Contrast / APCA | Verification Margin |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `bg_recessed` | `#F7E7ED` | `#F7E7EF` | `[0.942, 0.0190, 352.7°]` | — | Step to `bg_canvas`: `ΔE_OK = 0.033` |
| `bg_canvas` | `#FFF3F7` | `#FFF3F7` | `[0.975, 0.0139, 355.0°]` | — | `min_srgb = 0.0289`, `min_565 = 0.0251` (`>= 0.020`) |
| `bg_elevated` | `#EFE0E6` | `#EFE3E7` | `[0.920, 0.0182, 351.2°]` | — | Step from `bg_recessed`: `ΔE_OK = 0.022` |
| `bg_overlay` | `#E5D2DA` | `#E7D3DE` | `[0.882, 0.0235, 350.2°]` | — | Step from `bg_elevated`: `ΔE_OK = 0.038` |
| `fg_primary` | `#140B0E` | `#100C10` | — | `17.91:1` / `Lc +100.2` | On `bg_canvas` (`>= 13.43:1` on `bg_overlay`) |
| `accent_primary` | `#8C4B00` | `#8C4900` | `[0.482, 0.1142, 59.0°]` | `6.22:1` (`bg_canvas`) | `>= 4.67:1` on `bg_overlay`; `min_cvd_de` vs `cedar_border` (`#0369A1`) = `0.2062` |
| `accent_on_primary` | `#FFFFFF` | `#FFFFFF` | `[1.000, 0.0000, 0.0°]` | `6.73:1` on `#8C4B00` | Exceeds `4.5:1` floor |
| `status_warn` | `#3B2F00` | `#392C00` | — | `12.19:1` (`bg_canvas`) | `min_cvd_de` vs `accent_primary` = `0.1415` (`>= 0.08`) |
| `diff.del_bg` (`0.18`) | `#E11D48` | `#E71C4A` | `[0.586, 0.2220, 17.6°]` | `del_fg #450A0A`: `9.76:1` | Blended `#FACCD8` / `#ECBDCA`; `de_c = 0.0848` (`565: 0.0730`), `de_e = 0.0753` (`565: 0.0755`) |
| `diff.del_word_bg` (`0.34`) | `#BE123C` | `#BD1039` | — | `del_fg #450A0A`: `7.17:1` | `w_vs_l = 0.0935` (`>= 0.035`) |
| `diff.add_bg` (`0.18`) | `#16A34A` | `#10A24A` | — | `add_fg #052E16`: `9.81:1` | Blended `#D5E5D8` / `#C8D5CA`; `de_c = 0.0600` (`565: 0.0518`), `de_e = 0.0523` (`565: 0.0503`) |
| `diff.add_word_bg` (`0.36`) | `#15803D` | `#108239` | — | `add_fg #052E16`: `7.36:1` | `w_vs_l = 0.0911` (`>= 0.035`); CVD `diff_add_bg = #0284C7` (`de_c = 0.0681`, `w = #0369A1 @ 0.34`) |
| `diff.change_bg` (`0.18`) | `#D97706` | `#DE7508` | — | `change_fg #451A03`: `9.99:1` | Blended `#F8DDCC` / `#EBCDBE`; `de_c = 0.0650` (`565: 0.0576`), `de_e = 0.0578` (`565: 0.0592`) |
| `diff.change_word_bg` (`0.34`) | `#B45309` | `#B55508` | — | `change_fg #451A03`: `7.63:1` | `w_vs_l = 0.0865` (`>= 0.035`) |

#### `loha` Fallback Family (Pre-Manikya Slate and Rust)

| Token | `loha-dark` | `loha-light` | Role |
| :--- | :--- | :--- | :--- |
| `bg_canvas` | `#0D1117` | `#FFFFFF` | Neutral code well |
| `bg_recessed` | `#070A0F` | `#F6F8FA` | Structural rail |
| `bg_elevated` | `#161D29` | `#EEF2F6` | Panel surface |
| `accent_primary` | `#EA580C` | `#C2410C` | Legacy rust accent |

#### Dependent Chrome and Syntax Retuning

| Scope | Token | Old Hex | New Hex | Verification |
| :--- | :--- | :--- | :--- | :--- |
| `sharbh-dark` | `syntax.keyword` | `#F9A8D4` | `#E9D5FF` | `H = 306.7°`, `14.04:1` (`bg_canvas`), `d_const = 0.0963` |
| `sharbh-dark` | `syntax.keyword_control` | `#F472B6` | `#C084FC` | `H = 305.5°`, `7.23:1` (`bg_canvas`), `d_const = 0.1025` |
| `sharbh-dark` | `syntax.tag` | `#FCA5A5` | `#FFA585` | `H = 40.3°`, `9.99:1` (`bg_canvas`), `d_const = 0.1384`, `d_vp = 0.0946` |
| `sharbh-dark` | `fg_inverse`, `focus_ring_outer`, `ansi.color_0`, `ansi.terminal_bg`, `ansi.cursor_fg` | `#0D1117` | `#180C10` | Matches `bg_canvas` |
| `sharbh-dark` | `mermaid_bg` | `#161D29` | `#211018` | Matches `bg_elevated` |
| `sharbh-light` | `fg_inverse`, `focus_ring_outer`, `ansi.terminal_bg`, `ansi.cursor_fg` | `#FFFFFF` | `#FFF3F7` | Matches `bg_canvas` |
| `sharbh-light` | `mermaid_bg` | `#EEF2F6` | `#EFE0E6` | Matches `bg_elevated` |
| `sharbh-light` | `fg_disabled` | `#64748B` | `#525B6B` | `>= 4.75:1` on `bg_overlay` (`#64748B` drops to `3.30:1`) |

Keep `sharbh-dark` `fg_secondary` (`#CBD5E1`), `fg_muted` (`#94A3B8`), `fg_disabled` (`#7E8C9E`), `border_subtle` (`#64748B`), and `border_default` (`#7E8C9E`) unchanged; all clear `>= 3.52:1` borders and `>= 4.90:1` text on `bg_overlay`. Keep `sharbh-light` `fg_secondary` (`#334155`), `fg_muted` (`#475569`), `border_default` (`#475569`), and `border_subtle` (`#64748B`) unchanged.

#### Paired `manikya-*` Anchors (`brand/tokens.toml`)

| Anchor Stem | Dark Hex (`-dark`) | Dark `OKLCH` | Light Hex (`-light`) | Light `OKLCH` |
| :--- | :--- | :--- | :--- | :--- |
| `manikya-recessed` | `#100408` | `[0.132, 0.0271, 355.9]` | `#F7E7ED` | `[0.942, 0.0190, 352.7]` |
| `manikya-obsidian` | `#180C10` | `[0.173, 0.0220, 358.1]` | `#FFF3F7` | `[0.975, 0.0139, 355.0]` |
| `manikya-elevated` | `#211018` | `[0.201, 0.0316, 350.6]` | `#EFE0E6` | `[0.920, 0.0182, 351.2]` |
| `manikya-overlay` | `#311421` | `[0.239, 0.0505, 353.4]` | `#E5D2DA` | `[0.882, 0.0235, 350.2]` |
| `manikya-gold` | `#DC820A` | `[0.689, 0.1546, 63.3]` | `#8C4B00` | `[0.482, 0.1142, 59.0]` |
| `manikya-rose` | `#E11D48` | `[0.586, 0.2220, 17.6]` | `#7F1D1D` | `[0.396, 0.1331, 25.7]` |

---

### 2. Single-Source-of-Truth Pipeline

```mermaid
flowchart LR
    subgraph Tokens["Token Pipeline (srx-docgen)"]
        T["brand/tokens.toml + brand/themes/*.toml"] --> D["crates/srx-docgen (docs sync / check)"]
        D --> G["brand/generated/tokens.rs"]
        D --> DOC["brand/DESIGN.md + brand/ICONOGRAPHY.md"]
        D --> S["brand/assets/*.svg + mark.svg + mark-sm.svg + brand/print/*.svg"]
        D -->|"BrandTokens API"| W["crates/srx-site (CSS + contain_og)"]
        G --> I["crates/srx-icons (ThemeSpec + palette)"]
        G --> U["6 Surfaces: CLI, TUI, Desktop, IDE, Web, Mobile/TV"]
    end
    subgraph Rasters["Register A Raster Pipeline (srx-brand)"]
        M["brand/assets/foundry-hero.jpg (1344x756)"] --> B["crates/srx-brand (brand sync / check)"]
        B --> R["5 generated + 7 inspected manifest assets"]
    end
    Tokens -.->|"CI gates"| Rasters
```

* `brand/tokens.toml` and `brand/themes/*.toml` hold the sole color authority for tokens, UI themes, `sharbh.dev`, and Register A SVGs.
* `crates/srx-docgen` validates color math, emits `brand/generated/tokens.rs`, syncs `brand/DESIGN.md` front matter and `brand/ICONOGRAPHY.md`, and syncs `:root` `<style>` blocks inside diagram SVGs.
* `crates/srx-site` imports `srx_docgen::tokens::BrandTokens` directly to generate `sharbh.dev` chrome CSS and `contain_og.rs` PNG cards.
* `crates/srx-brand` derives `5` assets (`icon.jpg`, `avatar-mark-512.png`, and `3` wallpapers) and checks SHA-256 digests for all `12` assets in `brand/manifest.yaml`.

---

### 3. Validator Extensions (`srx-docgen`)

1. **`TOKEN_DIFF_WASHOUT` (blocking check):** For `sharbh-dark` and `sharbh-light` in Phase 1, blend `diff.add_bg`, `diff.del_bg`, `diff.change_bg`, and `cvd_overrides.diff_add_bg` with `blend_srgb` over `bg_canvas` and `bg_elevated`. Fail if `min_cvd_de < 0.035` against `bg_canvas` or `< 0.025` against `bg_elevated` in `sRGB8` or `RGB565`. Fail if word-diff blend clears line blend by `< 0.035`.
2. **`TOKEN_ACCENT_WARN_COLLISION` (blocking check):** On `sharbh-dark` and `sharbh-light`, fail if `min_cvd_de(accent_primary, status_warn) < 0.08` or `min_cvd_de(status_warn, cedar_border) < 0.08` in `sRGB8` (`1e-6` epsilon) across normal and Machado CVD modes.
3. **`brand_register_mode` sync:** Store `brand_register_mode = "dual-register"` in `brand/tokens.toml` `[meta]` and emit it in `BrandTokens::render_design_frontmatter()` for `brand/DESIGN.md`. Document it in prose inside `brand/ICONOGRAPHY.md`.
4. **Anchor table continuity:** Keep existing `REQUIRED_ANCHORS_*` keys (`obsidian-slate`, `forged-rust`, and peers) for `loha` and icon bindings (`Dark Factory`, `Voice Mic Live`). Keep `brand_palette_table` in `brand/ICONOGRAPHY.md` on the `10` legacy rows with a prose note pointing to `manikya-*` for `sharbh-*`.
5. **`.rodata` budget:** Keep `FAMILY_COUNT = 10`, `THEME_COUNT = 22`, and `STATIC_TABLE_BYTES = 13,164 B` (`< 20,480 B`). The `9` new alias strings slightly increase `.text`/`.rodata` outside `STATIC_TABLE_BYTES`.
6. **Boundary rule:** Keep `SKIP_DIRS` unchanged in `crates/srx-docgen/src/check.rs` (`shulni` and `prangri` skipped). Keep `bg_canvas` at slot `0` in `build_c8_theme_lut()`.

---

### 4. Ten-Family Rebalance and Alias Contract

* **Retire `nalanda`:** Delete `brand/themes/nalanda.toml`. Map `nalanda`, `nalanda-dark`, and `nalanda-light` to `patra`, `patra-dark`, and `patra-light` under `[meta.deprecated_aliases]`.
* **Add `loha`:** Create `brand/themes/loha.toml` in the reclaimed slot (`families` keeps `10` entries; `THEME_FAMILIES` in `srx-site` holds `11` entries including `hc`). Map `forge*` and `slate*` to `loha*` under `[meta.aliases]`.
* **Glossary:** Register `Manikya` and `loha` as Technical Names (`TN`) in `.srx/ste-glossary.toml` (the project-local STE dictionary). Keep `"nalanda"` for deprecation prose.
* **Resolver reuse:** Reuse the generated `ThemeResolver` in `brand/generated/tokens.rs` (`select_from_str()` is pure `no_std`, zero-I/O). Keep `alias_resolved_from` as the resolved **target** slug (`Some("patra-dark")`, `Some("loha-dark")`).

---

### 5. Emblem Optical-Size and Dual-Register Framing

* **Silver-white separator:** Keep the Trishula and crescent in silver-white (`#FFFFFF` to `#CBD5E1`, `L >= 0.92`) between the Emerald left wing (`#16A34A`) and Sapphire right wing (`#38BDF8`).
* **Manikya placement in `mark.svg`:** Set the tile gradient to `#180C10` → `#100408`. Add one radial crimson glow (`#E11D48`, `stop-opacity="0.22"`). Place one collar gem (`cx="128" cy="109" r="3.5" fill="#E11D48" stroke="#DC820A" stroke-width="1.5"`).
* **Small-icon variant (`<= 24 px`):** Add `brand/assets/mark-sm.svg` with solid fills, zero radial glow layers, and a dark gap around the collar gem.
* **Print marks:** Keep `brand/print/mark-{dark,light}.svg` transparent (no `<rect>`, zero gradients) and use `#8C4B00` (`6.73:1` on `#FFFFFF`) on `mark-light.svg`. Set `sticker-diecut.svg` tile to `#180C10`, keep its `#EC008C` cut contour, and exclude `#EC008C` from `TOKEN_DRIFT`.
* **Dual-register framing:** Wrap unchanged `hero.jpg`, `face.jpg`, and `trinity-banner.jpg` inside one fixed dark class `.register-b-frame` (`background: #070A0F; border: 1px solid #311421; padding: 6px;`) in both dark and light modes.

---

### 6. Observability, Diagnostics, and Rollback

* **Telemetry:** Emit existing `UiTelemetryEvent` from `crates/srx-ui/src/shell.rs` (`apply_resolved_theme`, `apply_resolved_theme_ref`) with `category = "theme"`, `detail = "theme_slug=...;theme_family=...;schema_sha256=...;alias_target=..."` (static `&'static str` values only), and `pinned_startup = false`.
* **Pixel-diff check:** Extend `VER-SURF-66` in `crates/srx-drive/src/workloads.rs` with an inline `quantize_rgb565` helper to assert non-zero `RGB565` delta for `SharbhDark` vs `LohaDark` and `SharbhLight` vs `LohaLight`.
* **Web cache safety:** Verify `?v=<12-hex-hash>` query parameters on `site.css`, `studio.css`, `og:image`, and `twitter:image`.
* **Two-commit rollback:** `Commit 1A` ships plumbing and scoped validators with zero visual delta. `Commit 1B` ships the palette swap, SVGs, and Foundry rasters. Reverting `Commit 1B` restores the prior identity without losing validator fixes. Users switch at runtime with `SRX_THEME=loha` or `theme = "loha"`.

---

## Alternatives Considered

### Alternative A: Ruby-on-Ruby Chrome

* **Pros:** Mirrors Shulni's emerald-on-emerald visual symmetry.
* **Cons:** Ruby buttons, tabs, and links collide with `status_fail`, diff deletions, and `Cedar` deny signals.
* **Trade-off outcome:** Rejected because interactive ruby controls blur error and deny state semantics.

### Alternative B: Neutral `#0D1117` / `#FFFFFF` Default With Hero Auras Only

* **Pros:** Zero diff-ground, `RGB565`, or `nalanda` migration work.
* **Cons:** Leaves `sharbh.dev` and default chrome indistinguishable from generic slate themes beside `prangri.dev` and `shulni.dev`.
* **Trade-off outcome:** Rejected because low-chroma Manikya obsidian with `TOKEN_DIFF_WASHOUT` and exact `RGB565` stops keeps contrast and delivers the Manikya identity.

### Alternative C: Expand to `11` Built-In Families

* **Pros:** Avoids `nalanda` deprecation and keeps old family slugs active.
* **Cons:** Duplicates the warm-red slot, breaks the `10`/`22`/`44` contract, adds `~1.2 KiB` `.rodata`, and orphans one card in `.grid-5`.
* **Trade-off outcome:** Rejected because aliasing `nalanda` to `patra` keeps the `10`/`22`/`44` contract and two-row switcher balanced.

### Alternative D: Move Slate Fallback to `brand/community/`

* **Pros:** Keeps `nalanda` active inside the `10` built-in families.
* **Cons:** Subject to `COMMUNITY_TABLE_BYTE_BUDGET` (`8,192 B`, community manifest cap) and `28`-key seed limits, and excludes slate from built-in `ThemeResolver` and `/brand/`.
* **Trade-off outcome:** Rejected because the neutral slate fallback needs full built-in diff and syntax tables.

### Alternative E: Alternative Slugs (`agni`, `forge`, `shila`)

* **Pros:** `forge` matches `ForgeProvider` (git forge trait) and `brand/VOICE.md` (tone guide); `agni` and `shila` follow Indic naming.
* **Cons:** `agni` (fire) contradicts cool blue-slate (`#0D1117`, `258°`). `forge` breaks the Indic slug rule for built-in families. `shila` is less specific than iron-slate (`loha`).
* **Trade-off outcome:** Rejected because `loha` keeps the Indic rule while `[meta.aliases]` exposes `forge` and `slate`.

### Alternative F: Zero Ruby Inside `mark.svg`

* **Pros:** Avoids RGB clutter at `16 px–32 px` and protanopia wing fusion.
* **Cons:** Disconnects `mark.svg` from Manikya chrome and Foundry assets.
* **Trade-off outcome:** Rejected because the silver-white Trishula (`L >= 0.92`), faint tile glow, and one collar gem prevent RGB collapse.

### Alternative G: Regenerate Register B Mythological Artwork Now

* **Pros:** Matches Register B body tints to Register A Foundry cores immediately.
* **Cons:** Changes many assets and risks limb-attachment or vestment regressions in finalized Trika artwork.
* **Trade-off outcome:** Rejected because `.register-b-frame` wraps unchanged Register B art cleanly under `dual-register` mode.

### Alternative H: Bare "Ruby" Name

* **Pros:** Avoids introducing a Sanskrit gemstone qualifier.
* **Cons:** Causes confusion with the Ruby programming language (`#CC342D`).
* **Trade-off outcome:** Rejected because `Manikya` (with `ruby` on first use) matches Prangri's `Indranila` pattern.

---

## Risks & Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| `status_warn` collides with sealed `Zone-0` `#FDE68A` | High — routine warnings mimic `Cedar` borders | Set `sharbh-dark` `status_warn = "#EAB308"` (`min_cvd_de = 0.1344` vs `#FDE68A`) and enforce in `TOKEN_ACCENT_WARN_COLLISION`. |
| `TOKEN_DIFF_WASHOUT` breaks legacy `loha` and peer themes | High — Phase 1 CI fails on `#FFFFFF` light diffs | Scope `TOKEN_DIFF_WASHOUT` to `sharbh-dark` and `sharbh-light` in Phase 1; roll out remaining `20` themes in a follow-up PR. |
| Renaming `#fam-nalanda` breaks `localStorage.srx_theme` | Medium — returning `/brand/` visitors lose theme choice | Add `{"fam-nalanda":"theme-parchment"}` fallback in `PREFS_JS` during `Commit 1A`. |
| `srx-brand` bakes `#070A0F` slate frame into Phase 2 rasters | Medium — visual halo mismatch on Manikya assets | Update `PillarKind::Sharbh.canvas` to `(16, 4, 8)` and test parity against `bg_recessed` in `cargo xtask brand check`. |
| Split Phase 1/2 deploy shows mismatched chrome and images | Medium — brand drift on live `sharbh.dev` | Land `Commit 1B` with both tokens and Foundry rasters, then run one `sharbh.dev` deploy. |
| Submodule schema skew across `prangri` and `shulni` | Low — detached worktrees skip submodules | Keep `SKIP_DIRS` unchanged; land `prangri` and `shulni` updates in separate follow-up PRs. |

---

## Non-Functional Requirements

### Security and Privacy

* Sealed `Zone-0` `Safety Capsule` hex values stay unchanged.
* `TOKEN_CAMOUFLAGE` enforces `min_cvd_de >= 0.08` between `accent_primary` and `cedar_border` (`#FDE68A` dark, `#0369A1` light).
* `TOKEN_ACCENT_WARN_COLLISION` enforces `min_cvd_de >= 0.08` for `accent_primary` vs `status_warn` and `status_warn` vs `cedar_border` on `sharbh-*`.
* Telemetry logs static `&'static str` literals only, never unknown user input strings.
* `sharbh.dev` keeps `0 B` JS/WASM on static pages, zero external font requests, and strict CSP headers.

### Performance and Budgets

* `STATIC_TABLE_BYTES` stays at `13,164 B` (`< 20,480 B` cap).
* `srx-arcade` shader source stays `<= 5,120 B`.
* `contain_og.rs` PNG cards stay `< 65,536 B`.
* All four `sharbh-dark` elevation stops round-trip in `RGB565` with zero drift.

### Rollout and Rollback

* `Commit 1A` adds plumbing and scoped checks with zero visual delta.
* `Commit 1B` applies the Manikya and `loha` swap, SVGs, and Foundry rasters so one `git revert` rolls back all visuals.
* Phase 3 uploads run manually outside Git; rollback re-uploads the prior `social-preview.png`.
* Runtime fallback uses `SRX_THEME=loha` or `theme = "loha"`.

---

## Future Improvements

* **Register B art refresh (Phase 4):** If lion body tint shifts later in `hero.jpg`, `face.jpg`, or `trinity-banner.jpg`, keep both wing hues unchanged and run limb-attachment QA.
* **Submodule PR — `prangri`:** Replace `nalanda` with `loha` in `prangri/brand/tokens.toml` (`shared_trinity_families`); `prangri/brand/DESIGN.md` has no `nalanda` entry.
* **Submodule PR — `shulni`:** Upgrade `shulni/brand/tokens.toml` `[meta].schema_version` to `2` with `shared_trinity_families`, `upstream_trinity_tokens`, `[anchors.oklch]`, and `emblem.obsidian_frame = "#0D1117"`.
* **`C8` capsule bank ticket:** Reconcile `bg_canvas_slot = 0` vs `capsule_normal_bank_start = 0` across `sharbh` and `prangri` with `C8_LUT_MAX_ENTRIES = 256` overflow checks.
* **Remaining `20` themes diff check:** Extend `TOKEN_DIFF_WASHOUT` across `loha` and all other built-in families after retuning `#FFFFFF` light diff alphas.
* **Deferred refactors:** Keep `ColorToken` `&'static ThemeSpec` API refactor, per-theme `[defaults.diff_alphas]`, 9-family `emit_chrome_block()` normalization, CSS `color-mix()`, `sharbh-light` `RGB565` snapping, and archived `nalanda` row out of Phase 1.
* **Shulni gemstone label & Phase 3 API:** Align `Marakata (emerald)` prose if approved across all three repositories, and automate Phase 3 upload if GitHub adds an official API.

---

## Detailed Implementation Plan

### Execution Sequence

1. **`Commit 1A` (Plumbing & Scoped Gates — zero visual delta):** Items `5` (partial), `6` (validators + front matter), `10` (`quantize_rgb565` + telemetry), `11` (`emit_core_token_css()` plumbing + `PREFS_JS` alias `"fam-nalanda" -> "theme-parchment"` + `guide_eyebrow("manikya")`), `14` (`topology-*` `<defs><style>` sync blocks), and `17` (`srx-brand` canvas parity test).
2. **`Commit 1B` (Palette Swap + SVGs + Foundry Rasters — atomic revert target):** Follow strict order: `1` (`brand/tokens.toml`) → `2–4` (`sharbh.toml`, `loha.toml`, delete `nalanda.toml`) → `6` (`nalanda -> loha` enum codegen) → `8` (`cargo xtask docs sync`) → `7, 9, 10` (`srx-docgen`/`srx-icons`/`srx-ui`/`srx-drive`) → `11–12` (`srx-site`/`srx-web`/`srx-pitch`/`srx-arcade`/`srx-flagship`) → `13–15` (SVGs + docs) → `17` (`srx-brand` `canvas: (16, 4, 8)` + Foundry rasters) → Verification Plan → single `sharbh.dev` deploy.
3. **Phase 3 (External Sync):** Run Item `18` after `website.yml` turns green.

### Target Files

#### 1. `brand/tokens.toml` (Modify — `Commit 1B`)

Replace `nalanda` with `loha` in `meta.families`. Add `brand_register_mode = "dual-register"` in `[meta]`. Add `nalanda`, `nalanda-dark`, and `nalanda-light` in `[meta.deprecated_aliases]` pointing to `patra*`. Add `forge*` and `slate*` in `[meta.aliases]` pointing to `loha*`. Replace `[families.nalanda]` with `[families.loha]`. Update `[families.sharbh]` subtitle to Manikya (ruby) obsidian and molten gold. Add the six paired `manikya-*` entries in `[anchors.oklch]` and `[anchors.hex]` from Section 1. Keep `obsidian-slate*` and `forged-rust*` anchors.

#### 2. `brand/themes/sharbh.toml` (Modify — `Commit 1B`)

Update `sharbh-dark` and `sharbh-light` to match the verified Section 1 tables:

| Polarity | Key | Value |
| :--- | :--- | :--- |
| `sharbh-dark` | `bg_recessed` / `bg_canvas` / `bg_elevated` / `bg_overlay` | `#100408` / `#180C10` / `#211018` / `#311421` |
| `sharbh-dark` | `fg_primary` / `fg_inverse` / `focus_ring_outer` / `mermaid_bg` | `#F8FAFC` / `#180C10` / `#180C10` / `#211018` |
| `sharbh-dark` | `accent_primary` / `accent_on_primary` / `status_warn` | `#DC820A` / `#100408` / `#EAB308` |
| `sharbh-dark` | `diff.add_bg` (`add_bg_alpha`) / `add_word_bg` (`add_word_bg_alpha`) | `#16A34A` (`0.26`) / `#22C55E` (`0.44`) |
| `sharbh-dark` | `diff.del_bg` (`del_bg_alpha`) / `del_word_bg` (`del_word_bg_alpha`) / `del_fg` | `#E11D48` (`0.26`) / `#F43F5E` (`0.42`) / `#FDA4AF` |
| `sharbh-dark` | `diff.change_bg` (`change_bg_alpha`) / `change_word_bg` (`change_word_bg_alpha`) / `change_fg` | `#D97706` (`0.24`) / `#F59E0B` (`0.42`) / `#FEF08A` |
| `sharbh-dark` | `cvd_overlay.diff_add_bg` / `ansi.{color_0,terminal_bg,cursor_fg}` | `#0369A1` / `#180C10` |
| `sharbh-dark` | `syntax.{keyword,keyword_control,tag}` | `#E9D5FF` / `#C084FC` / `#FFA585` |
| `sharbh-light` | `bg_recessed` / `bg_canvas` / `bg_elevated` / `bg_overlay` | `#F7E7ED` / `#FFF3F7` / `#EFE0E6` / `#E5D2DA` |
| `sharbh-light` | `fg_primary` / `fg_inverse` / `focus_ring_outer` / `mermaid_bg` / `fg_disabled` | `#140B0E` / `#FFF3F7` / `#FFF3F7` / `#EFE0E6` / `#525B6B` |
| `sharbh-light` | `accent_primary` / `accent_on_primary` / `status_warn` | `#8C4B00` / `#FFFFFF` / `#3B2F00` |
| `sharbh-light` | `diff.add_bg` (`add_bg_alpha`) / `add_word_bg` (`add_word_bg_alpha`) / `add_fg` | `#16A34A` (`0.18`) / `#15803D` (`0.36`) / `#052E16` |
| `sharbh-light` | `diff.del_bg` (`del_bg_alpha`) / `del_word_bg` (`del_word_bg_alpha`) / `del_fg` | `#E11D48` (`0.18`) / `#BE123C` (`0.34`) / `#450A0A` |
| `sharbh-light` | `diff.change_bg` (`change_bg_alpha`) / `change_word_bg` (`change_word_bg_alpha`) / `change_fg` | `#D97706` (`0.18`) / `#B45309` (`0.34`) / `#451A03` |
| `sharbh-light` | `cvd_overlay.diff_add_bg` / `ansi.{terminal_bg,cursor_fg}` | `#0284C7` / `#FFF3F7` |

#### 3. `brand/themes/loha.toml` (Create — `Commit 1B`)

Copy the pre-Manikya `sharbh.toml` tables into `brand/themes/loha.toml`. Rename `[themes.sharbh-*]` and `[cvd_overlay.sharbh-*]` headers to `[themes.loha-*]` and `[cvd_overlay.loha-*]`. Confirm `brand/themes/contrast.toml` stays unchanged.

#### 4. `brand/themes/nalanda.toml` (Delete — `Commit 1B`)

Delete `brand/themes/nalanda.toml`. Existing user configs resolve to `patra*` through `[meta.deprecated_aliases]`.

#### 5. `.srx/ste-glossary.toml` (Modify — `Commit 1A`)

Add `Manikya` and `loha` as Technical Names (`TN`). Keep `"nalanda"` for deprecation prose.

#### 6. `crates/srx-docgen/src/tokens.rs` and `crates/srx-docgen/src/check.rs` (Modify — `Commit 1A` / `1B`)

* **`tokens.rs` (`Commit 1A`):** Add `TOKEN_DIFF_WASHOUT` scoped to `sharbh-*` (`blend_srgb`, `run_audits`, and `audit_sbc_quantized_tokens`). Add `TOKEN_ACCENT_WARN_COLLISION` (`min_cvd_de >= 0.08`, `1e-6` epsilon, `sRGB8`, checking both `accent_primary` vs `status_warn` and `status_warn` vs `cedar_border`). Emit `brand_register_mode` in `render_design_frontmatter()`. Add `--srx-border-subtle` and `--srx-focus` in `sync_svg_palette_blocks()`. Exclude `#EC008C` die-cut contours in `TOKEN_DRIFT`. Keep `svg_known_hexes_for()` unchanged (already dynamic via `insert_anchor_and_ramp_hexes()`).
* **`tokens.rs` (`Commit 1B`):** Replace `nalanda` with `loha` in `FAMILY_SLUGS`, `POLARITY_THEMES`, `slug_to_theme_variant()`, `family_to_variant()`, and `render_tokens_rs()`. Change `slug_to_theme_variant()`, `family_to_variant()`, `slug_to_capsule_variant()`, and `ThemeId::polarity()` to return `Option`/`Result` (or `unreachable!`) instead of silent `_ =>` fallbacks.
* **`check.rs`:** Keep `SKIP_DIRS` unchanged (`shulni`, `prangri`). Zero submodule edits in Phase 1.

#### 7. `crates/srx-docgen/tests/brand_tokens.rs` (Modify — `Commit 1B`)

Commit the exact math assertions from `verify_manikya_v2.rs`. Add tests for `TOKEN_DIFF_WASHOUT`, `TOKEN_ACCENT_WARN_COLLISION`, `nalanda* -> patra*`, and `forge*`/`slate* -> loha*`.

#### 8. `brand/generated/tokens.rs` and `brand/generated/community.rs` (Regenerate — `Commit 1B`)

Run `cargo xtask docs sync`. Replace `ThemeFamily::Nalanda` with `ThemeFamily::Loha` and `ThemeId::{NalandaDark,NalandaLight}` with `ThemeId::{LohaDark,LohaLight}`. Confirm `brand/generated/community.rs` sync output stays clean.

#### 9. `crates/srx-icons/src/palette.rs`, `tests/theme.rs`, and `tests/community.rs` (Modify — `Commit 1B`)

Keep `ColorToken` literal values pinned in `crates/srx-icons/src/palette.rs` (label as legacy `loha` glyph bindings). Drop manual edits in `crates/srx-icons/src/theme.rs` (reuse generated `ThemeResolver`). Update `ThemeFamily::Loha` references in `tests/theme.rs` (`alias_resolved_from` stays `Some("patra-light")`). Confirm `tests/community.rs` keeps `"nord-frost" -> Some("nord")`.

#### 10. `crates/srx-ui/src/shell.rs` and `crates/srx-drive/src/workloads.rs` (Modify — `Commit 1A` / `1B`)

In `crates/srx-ui/src/shell.rs` (`apply_resolved_theme` / `apply_resolved_theme_ref`), emit `UiTelemetryEvent` (`category = "theme"`, `detail = "theme_slug=...;theme_family=...;schema_sha256=...;alias_target=..."`, `pinned_startup = false`) using static `&'static str` values only. Do not edit `crates/srx-kit/src/lib.rs` (re-export barrel; `UiTelemetrySink` lives in `mcp_host.rs`). In `crates/srx-drive/src/workloads.rs`, add inline `quantize_rgb565` (`r >> 3, g >> 2, b >> 3`) before `diff_images` in `VER-SURF-66` and assert delta `> 0` for `SharbhDark` vs `LohaDark` and `SharbhLight` vs `LohaLight`.

#### 11. `crates/srx-site/` (Modify — `Commit 1A` / `1B`)

* **`src/theme.rs`:** Route `THEME_FAMILIES[0]` through `emit_chrome_block()` in `emit_core_token_css()` (leave `THEME_FAMILIES[1..]` unchanged) and emit `.theme-dot--sharbh`. Emit `--srx-overlay` (`bg_overlay`), `--srx-accent-hi` (`#F59E0B` / `#6E3B00`), `--srx-accent-gold` (`#FDE68A` / `#3B2F00`), `--srx-accent-deep` (`#9A3412` / `#5C3100`), `--srx-specular`, `--srx-grid`, `--srx-grid-major`, and `--srx-info-ink`. Change `write_theme_and_assets()` to fail closed without `BrandTokens`. In `THEME_FAMILIES`, replace `fam-nalanda` with `fam-loha`. In `PREFS_JS`, map `"fam-nalanda"` to `"theme-parchment"`. Keep `#theme-obsidian` as the radio ID for DOM stability.
* **`assets/tokens.css`:** Delete only color declarations in lines `29–64`, `167–185`, and `192–210` (keep fonts, spacing, radii, easing, and `--nx-*` bridge in `27–160`). Update `#fam-nalanda` (`484`, `613`, `624`) to `#fam-loha`, `.theme-dot--auto` (`598`), `.theme-dot--sharbh` (`599`), `.hero-mark` glow (`758`: `rgba(220, 130, 10, 0.35)`), `.tseg-3` (`1502`: `var(--srx-accent)`), `.swatch--*` (`1687–1691`), `.gallery-img--portrait` (`1740`: `#100408`), `.print-media--dark` (`2295`: `var(--srx-bg)`), and `.lockup-stage--{dark,light}` (`2585–2586`: `var(--srx-band)`). Add `.register-b-frame { background: #070A0F; border: 1px solid #311421; padding: 6px; }`.
* **`src/routes.rs`:** Add `"manikya" => Some("Guide &middot; Manikya Brand Identity"),` in `guide_eyebrow()`. Update `render_brand_page()` `tokens` array (`6668+`) and `theme_color_meta()` fallbacks (`#180C10` / `#FFF3F7`). Wrap Register B images in `.register-b-frame`. (No `#fam-nalanda` literal exists in `routes.rs`.)
* **`src/contain_og.rs`:** Pass `&BrandTokens` (fail closed if absent) and apply `bg_canvas #180C10`, `bg_bar #100408`, `bg_panel #211018`, `bg_inset #15090D`, `grid_line #2A141E`, `border #4A2434`, `ink #F8FAFC`, `prose #CBD5E1`, `muted #94A3B8`, `amber #DC820A`, `amber_soft #3B220A`, `danger #F87171`, `danger_soft #3A121C`, `ok #4ADE80`, `ok_soft #102E1E`, `info #38BDF8` (`< 65,536 B` PNGs).
* **`assets/{pitch,arcade,flagship}.css`:** Update dark/light fallback hex values to match Section 1.
* **`tests/integration.rs`:** Update `release_manifest_activates_downloads_page` (`L397`, `L403`: `#180C10` / `#FFF3F7`) and `nextgen_motion_syntax_mermaid_popovers_and_consoles_present` (`L673–L674`: `--srx-header-bg: #180C10;` / `#FFF3F7;`; `L874–L876`: `#180C10`, `#DC820A`, `#F8FAFC`). Assert `?v=` hashes on `og:image` and `twitter:image`.

#### 12. Secondary Crates (Modify — `Commit 1B`)

* **`crates/srx-web/src/ui.rs`:** Replace `nalanda` with `loha` in `TRINITY_FAMILIES`. In `BASE_APP_CSS` dark `:root`, set `--bg: #180C10; --panel: #211018; --elev: #311421; --term-bg: #100408; --accent: #DC820A; --accent-hi: #F59E0B; --cta-ink: #180C10; --warn: #EAB308;`. In both light blocks (`L163–L189`), replace `#F4F5F7`/`#8A6642` with `--bg: #FFF3F7; --panel: #F7E7ED; --elev: #EFE0E6; --term-bg: #180C10; --ink: #140B0E; --prose: #334155; --muted: #475569; --accent: #8C4B00; --accent-hi: #6E3B00; --cta-bg: #140B0E; --cta-ink: #FFF3F7; --warn: #3B2F00; --bad: #B91C1C; --info: #0369A1;`.
* **`crates/srx-pitch/src/{pptx,pdf,svg_render}.rs`:** In `pptx.rs`, set `dk1 = 180C10`, `dk2 = 211018`, `accent1 = DC820A`, and `"target_model_pre_revenue" => "DC820A"`. In `pdf.rs`, set canvas `0.094 0.047 0.063 rg`, panel `0.129 0.063 0.094 rg`, recessed `0.063 0.016 0.031 rg`, and accent/tier `0.863 0.510 0.039`. Match hex values in `svg_render.rs`.
* **`crates/srx-arcade/src/{cedar,shaders}.rs`:** Update `SPEC_CEDAR.palette` only (`([0.094, 0.047, 0.063], [0.129, 0.063, 0.094, 1.0], [0.863, 0.510, 0.039, 1.0])`); keep the other `5` title palettes distinct. In `shaders.rs`, set `gateTint = vec3(0.86,0.51,0.04)` and `hemi = mix(vec3(.09,.05,.06),vec3(.19,.08,.13),N.y*.5+.5)*ao` (keep `rimTint` Sapphire; verify `<= 5,120 B`).
* **`crates/srx-flagship/src/world.rs`:** Set `runner_bg_fog = [0.09, 0.05, 0.06]`, `runner_scarf_color = [0.86, 0.51, 0.04]`, `match3_board_color = [0.13, 0.06, 0.09]`, `match3_seal_color = [0.92, 0.70, 0.03]`, and `match3_taint_color = [0.88, 0.11, 0.28]`.

#### 13. Brand & Print SVGs (Modify / Create — `Commit 1B`)

* Create `brand/assets/mark-sm.svg` (`<= 24 px`, solid fills, zero radial glow, dark gap around collar gem).
* Update `brand/assets/mark.svg` with tile gradient `#180C10` → `#100408`, radial glow (`#E11D48`, `stop-opacity="0.22"`), and collar gem (`cx="128" cy="109" r="3.5" fill="#E11D48" stroke="#DC820A" stroke-width="1.5"`).
* Update `lockup-{dark,light}.svg` and `trinity-lockup-{dark,light}.svg`. Fix `"SHAHRB"` → `"SHARBH"` in `brand/assets/lockup-dark.svg:52` and `brand/assets/lockup-light.svg:40`.
* Keep `brand/print/mark-{dark,light}.svg` transparent (no `<rect>`, zero gradients). Use `#8C4B00` bezel on `mark-light.svg`.
* Set `brand/print/sticker-diecut.svg` tile to `#180C10` and keep `<rect stroke="#EC008C"/>`. Confirm `brand/assets/mono.svg` stays unchanged.

#### 14. Diagram SVGs (Modify — `Commit 1A` / `1B`)

In `brand/assets/topology-{dark,light}.svg`, insert `<defs><style>/* srx:sync:start:svg_palette_{dark,light} */ ... /* srx:sync:end:svg_palette_{dark,light} */</style></defs>` in `Commit 1A`. In `Commit 1B`, map `#0D1117 -> var(--srx-bg, ...)`, `#070A0F -> var(--srx-recessed, ...)`, `#161D29 -> var(--srx-elevated, ...)`, `#30363D/#D0D7DE -> var(--srx-border-subtle, ...)`, `#EA580C/#C2410C -> var(--srx-accent, ...)`, `#F59E0B -> var(--srx-warn, ...)`, `#FDE68A -> var(--srx-focus, ...)`, `#16A34A -> var(--srx-pass, ...)`, `#38BDF8 -> var(--srx-info, ...)`, `#94A3B8 -> var(--srx-muted, ...)`, and `#F8FAFC -> var(--srx-fg, ...)` across `{terminal,budgets,topology,typography}-{dark,light}.svg`.

#### 15. Docs (Modify — `Commit 1B`)

Update `brand/DESIGN.md` (via `cargo xtask docs sync`), `brand/ICONOGRAPHY.md` (prose note for `brand_register_mode: "dual-register"` and `manikya-*` cross-reference), and `design/brand.md` (`schema_version = 2` alignment). `design/README.md` already links `./manikya.md`.

#### 16. `crates/srx-brand/src/lib.rs`, Foundry Rasters, and `brand/manifest.yaml` (`Commit 1A` / `1B`)

* **`crates/srx-brand/src/lib.rs`:** Add a canvas-parity test in `Commit 1A`. In `Commit 1B`, update `PillarKind::Sharbh.spec()` to `canvas: (16, 4, 8)` (`#100408`) and keep `rim: (56, 189, 248)` (Sapphire wing rim). Keep `srx-brand` free of `srx-docgen`.
* **Master + derived (`5` generated by `cargo xtask brand sync`):** Regenerate `brand/assets/foundry-hero.jpg` (`1344×756`, Manikya obsidian core with Emerald left and Sapphire right wings), then generate `icon.jpg`, `avatar-mark-512.png`, `desktop-sharbh-foundry-2560x1440.jpg`, `ultrawide-sharbh-foundry-3440x1440.jpg`, and `mobile-sharbh-foundry-1290x2796.jpg`.
* **Manual manifest assets (`7` inspected by `cargo xtask brand check`):** Regenerate `social-preview.png`, `x-header-foundry.jpg`, `x-header-trinity-lockup.jpg`, `linkedin-banner-foundry.jpg`, `youtube-banner-foundry.jpg`, and `og-foundry-1200x630.jpg` (plus `foundry-hero.jpg` = `12` tracked assets in `brand/manifest.yaml`). Note: `brand/assets/social-banner.jpg` sits outside `brand/manifest.yaml`.

#### 17. External GitHub Settings and OG Caches (Manual Sync — Phase 3)

Upload `brand/assets/social-preview.png` at `https://github.com/SharbhDev/sharbh/settings`. Refresh OG preview caches for `https://sharbh.dev/` on X, LinkedIn, Slack, and Discord. Note: `.github/workflows/brand-sync.yml` dispatches cross-repo events only when `secrets.BRAND_SYNC_TOKEN` is set.

---

### Verification Plan

* **Token and doc checks:** Run `SRX_NO_PREBUILT=1 cargo xtask docs sync && SRX_NO_PREBUILT=1 cargo xtask docs check`. Confirm zero errors across WCAG, APCA, Machado CVD, `TOKEN_CANVAS_COLLISION`, `TOKEN_CAMOUFLAGE`, `TOKEN_DIFF_WASHOUT`, `TOKEN_ACCENT_WARN_COLLISION`, `RGB565`, `GENERATED_DRIFT`, and `TOKEN_DRIFT`.
* **Crate test suites:** Run `cargo test -p srx-docgen -p srx-icons -p srx-ui -p srx-drive -p srx-web -p srx-pitch -p srx-arcade -p srx-flagship -p srx-brand`. Confirm `10` families, `22` themes, `44` CVD states, `STATIC_TABLE_BYTES = 13,164 B < 20,480 B`, `VER-SURF-34`, `VER-SURF-65`, and `VER-SURF-66`.
* **Site checks:** Run `cargo test --manifest-path crates/srx-site/Cargo.toml && SRX_NO_PREBUILT=1 cargo xtask site check`. Confirm `0 B` JS/WASM on static pages, `contain_og.rs` PNGs `< 65,536 B`, and `?v=` hashes on CSS, `og:image`, and `twitter:image`.
* **Workspace lint and parity:** Run `cargo clippy --workspace --all-targets -- -D warnings && cargo xtask validate`. Confirm zero warnings, `nx.css`/`nx.rs` byte parity across `sharbh`, `prangri`, and `shulni`, and `srx-arcade` shader size `<= 5,120 B`.
* **Raster check (`Commit 1B`):** Run `cargo xtask brand sync && cargo xtask brand check --pillar sharbh --repo .` (`--pillar` selects `sharbh`; `--repo .` scans the workspace root). Confirm `12` manifest assets pass SHA-256 verification and `.github/workflows/brand-sync.yml` plus `.github/workflows/website.yml` pass.
* **Live check (Phase 3):** Fetch `https://sharbh.dev/`, `https://sharbh.dev/brand/`, and `https://sharbh.dev/build-manifest.json` with `curl -fsSL`. Confirm `--srx-bg: #180C10`, `--srx-accent: #DC820A`, and updated SHA-256 hashes. Reload `https://github.com/SharbhDev/sharbh/settings` to confirm the social preview upload.

---

## Research Evidence Base

| Paper / Identifier | Disposition | Domain Brief | Role in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Machado (2009) defines CVD simulation matrices in linear RGB for `ΔE_OK >= 0.12`, `TOKEN_CAMOUFLAGE`, `TOKEN_DIFF_WASHOUT`, and `TOKEN_ACCENT_WARN_COLLISION`. |
| [`10.1145/1073204.1073303`](https://doi.org/10.1145/1073204.1073303) | `baseline` | [editor](../research/editor.md) | Resolution-independent curves keep `mark.svg` edges sharp at `16 px` through `68 px` icon sizes. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Human response-time thresholds set upper limits for UI transitions and zero-math theme swaps. |

---

*Drafted with EGM*
